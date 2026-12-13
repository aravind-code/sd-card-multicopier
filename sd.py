#!/usr/bin/env python3
r"""
SD Card Multi-Copier v6.2 (Linux + Windows) - hardened build
Two modes ("Copy from"):
  * Image file -> many SD cards in parallel, verified with SHA-256
  * SD card    -> one or many SD cards (clone). The source card is read once into an
                  image (whole card, or only up to the end of its last partition),
                  then written to every target and verified. The source is never written.
Linux also has a QEMU test-boot for Raspberry Pi images.

LINUX
  Needs : sudo apt install libxcb-cursor0 qemu-system-arm qemu-utils   (QEMU only for Test Boot)
  Setup : python3 -m venv venv && ./venv/bin/pip install "PySide6==6.11.0" pyinstaller
  Run   : sudo -E ./venv/bin/python sd.py
  Build : ./venv/bin/pyinstaller --onefile --windowed --name SDCopier sd.py

WINDOWS (10 / 11)
  Setup : py -m venv venv  &&  venv\Scripts\pip install "PySide6==6.11.0" pyinstaller
  Run   : venv\Scripts\python sd.py          (asks for administrator rights itself)
  Build : venv\Scripts\pyinstaller --onefile --windowed --uac-admin --name SDCopier sd.py

Fail-safe design
  * Every card runs in its own worker thread; a failing / removed / stuck card only
    affects its own row. The UI thread never touches a disk; external commands time out.
  * Hot-plug aware: removal is detected within ~1.5 s, new cards appear automatically.
  * Closing (or Ctrl+C / kill) always exits within a few seconds, even if a card is
    stuck inside the OS driver.
  * Safety checks before every write: system disk excluded, same card still in the
    slot, write-protect, size, image not stored on that card, card not in use.
  * Windows: drive letters are locked + dismounted, I/O is uncached + write-through,
    and the partition table is written last so Windows never mounts a half-written card.
  * Log: /var/log/sdcopier.log (Linux) or C:\ProgramData\SDCopier\sdcopier.log (Windows).
"""
import sys, os, json, time, hashlib, subprocess, shutil, tempfile, selectors
import errno, signal, stat, struct, threading, logging, traceback, ctypes, ctypes.util, faulthandler, gc
IS_WIN = sys.platform == "win32"
if not IS_WIN:
    import fcntl
from logging.handlers import RotatingFileHandler

from PySide6.QtCore import QThread, Signal, Qt, QTimer, QUrl
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLabel, QFileDialog, QTableWidget, QTableWidgetItem,
    QProgressBar, QCheckBox, QMessageBox, QHeaderView, QAbstractItemView,
    QRadioButton, QButtonGroup, QComboBox)

APP_VERSION = "6.2"
CHUNK = 4 * 1024 * 1024      # 4 MB per read/write
SCAN_INTERVAL = 1.5          # seconds between hot-plug scans
STALL_SECS = 20              # no progress for this long -> "Not responding"
CLOSE_WAIT = 6               # seconds to wait for jobs on exit before forcing
BOOT_TIMEOUT = 900           # emulated Pi boots slowly
CMD_TIMEOUT = 20             # default timeout for external commands
SYSTEM_MOUNTS = ("/", "/boot", "/boot/efi", "/home", "/usr", "/var", "[SWAP]")
IMAGE_KEY = "__image__"

# ------------------------------------------------------------------ logging
def _setup_logging():
    log = logging.getLogger("sdcopier")
    log.setLevel(logging.INFO)
    path = None
    if IS_WIN:
        base = os.path.join(os.environ.get("ProgramData") or tempfile.gettempdir(), "SDCopier")
        try:
            os.makedirs(base, exist_ok=True)
        except OSError:
            base = tempfile.gettempdir()
        candidates = (os.path.join(base, "sdcopier.log"),)
    else:
        candidates = ("/var/log/sdcopier.log", os.path.join(tempfile.gettempdir(), "sdcopier.log"))
    for p in candidates:
        try:
            h = RotatingFileHandler(p, maxBytes=2_000_000, backupCount=3)
            h.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
            log.addHandler(h)
            path = p
            break
        except OSError:
            continue
    if sys.stderr is not None:
        log.addHandler(logging.StreamHandler(sys.stderr))
    return log, path or "(no log file)"

LOG, LOG_PATH = _setup_logging()

# If a native crash (segfault / abort) ever happens, dump every thread's Python
# stack into the log so the exact cause is visible.
try:
    _crash_file = open(LOG_PATH if os.path.isabs(LOG_PATH) else os.devnull, "a")
    faulthandler.enable(file=_crash_file, all_threads=True)
except Exception:
    try:
        faulthandler.enable(all_threads=True)
    except Exception:
        pass

# ------------------------------------------------------------------ emergency cleanup registry
_cleanup_lock = threading.Lock()
_cleanups = {}

def add_cleanup(key, fn):
    with _cleanup_lock:
        _cleanups[key] = fn

def remove_cleanup(key):
    with _cleanup_lock:
        _cleanups.pop(key, None)

def run_cleanups():
    with _cleanup_lock:
        fns = list(_cleanups.values())
        _cleanups.clear()
    for fn in fns:
        try:
            fn()
        except Exception:
            LOG.exception("cleanup failed")

# ------------------------------------------------------------------ helpers
class Cancelled(Exception):
    pass

class UserError(Exception):
    """An error whose message is shown to the user as-is."""

def run(cmd, timeout=CMD_TIMEOUT):
    """subprocess.run that never hangs and never raises."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        LOG.warning("command timed out: %s", " ".join(cmd))
        return subprocess.CompletedProcess(cmd, -1, "", "timed out")
    except OSError as e:
        return subprocess.CompletedProcess(cmd, -1, "", str(e))

def _flag(v):
    return v in (True, 1, "1", "true", "True")

def is_blockdev(path):
    try:
        return stat.S_ISBLK(os.stat(path).st_mode)
    except OSError:
        return False

def blockdev_size(path):
    """Current size of a block device from sysfs (0 = no media / gone)."""
    try:
        with open(f"/sys/class/block/{os.path.basename(path)}/size") as f:
            return int(f.read().strip()) * 512
    except (OSError, ValueError):
        return 0

def partition_path(dev, n):
    return f"{dev}p{n}" if dev[-1].isdigit() else f"{dev}{n}"

USB_NAMES = {"1.5": "USB 1.0", "12": "USB 1.1", "480": "USB 2.0",
             "5000": "USB 3.0", "10000": "USB 3.1", "20000": "USB 3.2"}

def usb_speed(dev):
    try:
        p = os.path.realpath(f"/sys/block/{os.path.basename(dev)}/device")
        while p and p != "/":
            f = os.path.join(p, "speed")
            if os.path.isfile(f):
                with open(f) as fh:
                    s = fh.read().strip()
                return f"{USB_NAMES.get(s, 'USB')} ({s} Mbps)"
            p = os.path.dirname(p)
    except OSError:
        pass
    return "Unknown"

def _walk(node, mounts, majmins):
    if node.get("mountpoint"):
        mounts.append(node["mountpoint"])
    if node.get("maj:min"):
        majmins.add(node["maj:min"])
    for c in node.get("children") or []:
        _walk(c, mounts, majmins)

def list_cards():
    """All removable/USB disks that are safe to write. None if the scan failed."""
    return _list_cards_win() if IS_WIN else _list_cards_linux()

def _list_cards_linux():
    r = run(["lsblk", "-J", "-b", "-o",
             "PATH,NAME,MAJ:MIN,SIZE,RM,RO,TRAN,MODEL,SERIAL,TYPE,MOUNTPOINT"], timeout=8)
    if r.returncode != 0:
        return None
    try:
        data = json.loads(r.stdout)
    except ValueError:
        return None
    cards = []
    for d in data.get("blockdevices", []):
        if d.get("type") != "disk" or not d.get("path"):
            continue
        mounts, majmins = [], set()
        _walk(d, mounts, majmins)
        if any(m in SYSTEM_MOUNTS or m.startswith("/boot") for m in mounts):
            continue                       # never touch the system disk
        if not (_flag(d.get("rm")) or d.get("tran") == "usb"):
            continue                       # internal disks are never listed
        size = int(d.get("size") or 0)
        if size <= 0:
            continue                       # empty card-reader slot
        path, serial = d["path"], (d.get("serial") or "").strip()
        cards.append({
            "path": path, "size": size, "ro": _flag(d.get("ro")),
            "model": (d.get("model") or "").strip(), "serial": serial,
            "holds": sorted(majmins), "mounts": mounts, "usb": usb_speed(path),
            "key": f"{path}|{serial}|{size}",
        })
    return cards

def card_by_path(path):
    cards = list_cards()
    if cards is None:
        raise UserError("Could not scan devices (lsblk failed)")
    return next((c for c in cards if c["path"] == path), None)

# ------------------------------------------------------------------ Windows disk layer (Win32 API, no tools)
GENERIC_READ, GENERIC_WRITE = 0x80000000, 0x40000000
FILE_SHARE_RW, OPEN_EXISTING = 0x3, 3
FILE_FLAG_NO_BUFFERING, FILE_FLAG_WRITE_THROUGH = 0x20000000, 0x80000000
IOCTL_STORAGE_QUERY_PROPERTY = 0x2D1400
IOCTL_DISK_GET_LENGTH_INFO = 0x7405C
IOCTL_DISK_IS_WRITABLE = 0x70024
IOCTL_DISK_GET_DRIVE_GEOMETRY = 0x70000
IOCTL_DISK_UPDATE_PROPERTIES = 0x70140
IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS = 0x560000
FSCTL_LOCK_VOLUME, FSCTL_UNLOCK_VOLUME, FSCTL_DISMOUNT_VOLUME = 0x90018, 0x9001C, 0x90020
BUS_NAMES = {7: "USB", 12: "SD", 13: "MMC", 1: "SCSI", 3: "ATA", 11: "SATA", 17: "NVMe"}
CARD_BUSES = (7, 12, 13)                       # USB, SD, MMC
WIN_REMOVED = (2, 3, 15, 21, 55, 433, 1167)    # file/path not found, not ready, no such device...
INVALID_HANDLE = (1 << (8 * ctypes.sizeof(ctypes.c_void_p))) - 1

k32 = None
if IS_WIN:
    from ctypes import wintypes as wt
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                                wt.DWORD, wt.DWORD, ctypes.c_void_p]
    k32.DeviceIoControl.restype = wt.BOOL
    k32.DeviceIoControl.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.c_void_p, wt.DWORD,
                                    ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
    for _f in ("ReadFile", "WriteFile"):
        getattr(k32, _f).restype = wt.BOOL
        getattr(k32, _f).argtypes = [ctypes.c_void_p, ctypes.c_void_p, wt.DWORD,
                                     ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
    k32.SetFilePointerEx.restype = wt.BOOL
    k32.SetFilePointerEx.argtypes = [ctypes.c_void_p, ctypes.c_longlong, ctypes.c_void_p, wt.DWORD]
    k32.FlushFileBuffers.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.VirtualAlloc.restype = ctypes.c_void_p
    k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD]
    k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wt.DWORD]
    k32.GetLogicalDrives.restype = wt.DWORD
    k32.OpenThread.restype = ctypes.c_void_p
    k32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k32.CancelSynchronousIo.argtypes = [ctypes.c_void_p]
    k32.CreateMutexW.restype = ctypes.c_void_p
    k32.CreateMutexW.argtypes = [ctypes.c_void_p, wt.BOOL, wt.LPCWSTR]

def _lasterr():
    return ctypes.get_last_error()

class WinErr(OSError):
    def __init__(self, code, what=""):
        super().__init__(errno.EIO, f"Windows error {code}{(' in ' + what) if what else ''}")
        self.winerror = code

def _w_open(path, access, flags=0):
    h = k32.CreateFileW(path, access, FILE_SHARE_RW, None, OPEN_EXISTING, flags, None)
    if not h or h == INVALID_HANDLE:
        raise WinErr(_lasterr(), "open " + path)
    return h

def _w_close(h):
    if h:
        k32.CloseHandle(h)

def _ioctl(h, code, inbuf=None, outsize=0):
    out = ctypes.create_string_buffer(outsize) if outsize else None
    ret = ctypes.c_ulong(0)
    if not k32.DeviceIoControl(h, code, inbuf, len(inbuf) if inbuf else 0,
                               out, outsize, ctypes.byref(ret), None):
        raise WinErr(_lasterr(), hex(code))
    return out.raw[:ret.value] if out else b""

def _cstr(blob, off):
    if not off or off >= len(blob):
        return ""
    end = blob.find(b"\0", off)
    return blob[off:end if end >= 0 else None].decode("ascii", "replace").strip()

def _win_disk(n):
    """Facts about \\\\.\\PhysicalDriveN, or None if it does not exist."""
    path = rf"\\.\PhysicalDrive{n}"
    try:
        h = _w_open(path, GENERIC_READ)
    except OSError:
        return None
    try:
        d = _ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, struct.pack("<II4x", 0, 0), 1024)
        info = {"path": path, "removable": bool(d[10]), "bus": struct.unpack_from("<I", d, 28)[0],
                "model": f"{_cstr(d, struct.unpack_from('<I', d, 12)[0])} "
                         f"{_cstr(d, struct.unpack_from('<I', d, 16)[0])}".strip(),
                "serial": _cstr(d, struct.unpack_from("<I", d, 24)[0]),
                "size": 0, "ro": False, "sector": 512}
        try:
            info["size"] = struct.unpack("<q", _ioctl(h, IOCTL_DISK_GET_LENGTH_INFO, None, 8)[:8])[0]
        except OSError:
            info["size"] = 0                     # empty card-reader slot
        try:
            _ioctl(h, IOCTL_DISK_IS_WRITABLE)
        except OSError as e:
            info["ro"] = getattr(e, "winerror", 0) == 19
        try:
            g = _ioctl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY, None, 24)
            info["sector"] = struct.unpack_from("<I", g, 20)[0] or 512
        except OSError:
            pass
        return info
    except OSError:
        return None
    finally:
        _w_close(h)

def _win_letters_by_disk():
    """{disk number: ["E:", ...]} for every mounted drive letter."""
    found = {}
    mask = k32.GetLogicalDrives()
    for i in range(26):
        if not (mask >> i) & 1:
            continue
        letter = chr(65 + i) + ":"
        try:
            h = _w_open(rf"\\.\{letter}", 0)
        except OSError:
            continue
        try:
            d = _ioctl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, None, 512)
            for k in range(struct.unpack_from("<I", d, 0)[0]):
                found.setdefault(struct.unpack_from("<I", d, 8 + 24 * k)[0], []).append(letter)
        except OSError:
            pass
        finally:
            _w_close(h)
    return found

def _list_cards_win():
    letters = _win_letters_by_disk()
    system = (os.environ.get("SystemDrive") or "C:").upper()
    cards = []
    for n in range(32):
        info = _win_disk(n)
        if info is None:
            continue
        mine = letters.get(n, [])
        if system in mine:
            continue                             # never touch the Windows disk
        if not (info["removable"] or info["bus"] in CARD_BUSES):
            continue                             # internal disks are never listed
        if info["size"] <= 0:
            continue                             # empty slot
        cards.append({
            "path": info["path"], "size": info["size"], "ro": info["ro"],
            "model": info["model"], "serial": info["serial"], "holds": sorted(mine),
            "mounts": sorted(mine), "usb": BUS_NAMES.get(info["bus"], "Other"),
            "sector": info["sector"], "key": f"{info['path']}|{info['serial']}|{info['size']}",
        })
    return cards

def win_disk_gone(path):
    try:
        n = int(path.rsplit("PhysicalDrive", 1)[-1])
    except ValueError:
        return True
    info = _win_disk(n)
    return info is None or info["size"] <= 0

def describe_win_error(code):
    if code in WIN_REMOVED:
        return "Card removed"
    if code == 19:
        return "Write-protected (check lock switch)"
    if code == 5:
        return "Access denied - card in use (close Explorer windows on it)"
    if code in (32, 33):
        return "Card busy (used by another program)"
    if code in (23, 31, 483, 1117):
        return "I/O error (faulty card or reader)"
    if code in (38, 112):
        return "Card full / smaller than image"
    if code == 995:
        return "Stopped"
    return f"Windows error {code}"

def image_location(path):
    """Where the image file lives, comparable with card["holds"]."""
    if IS_WIN:
        return os.path.splitdrive(os.path.abspath(path))[0].upper()     # "E:"
    return file_majmin(path)

def fmt_dur(sec):
    if sec < 10:
        return f"{sec:.1f}s"
    sec = int(round(sec))
    if sec < 60:
        return f"{sec}s"
    if sec < 3600:
        return f"{sec // 60}m {sec % 60:02d}s"
    return f"{sec // 3600}h {sec % 3600 // 60:02d}m"

def display_name(card):
    if IS_WIN:
        n = card["path"].rsplit("PhysicalDrive", 1)[-1]
        return f"Disk {n}" + (f"  ({', '.join(card['mounts'])})" if card["mounts"] else "")
    return card["path"]

def file_majmin(path):
    st = os.stat(path)
    return f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}"

def compressed_kind(path):
    try:
        with open(path, "rb") as f:
            head = f.read(6)
    except OSError:
        return None
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    return None

def write_all(fd, buf):
    view = memoryview(buf)
    while view:
        n = os.write(fd, view)
        if n <= 0:
            raise OSError(errno.EIO, "short write")
        view = view[n:]

def describe_error(e, dev):
    """Turn an OS error into a clear message for the status column."""
    if isinstance(e, Cancelled):
        return "Stopped"
    if isinstance(e, UserError):
        return str(e)
    if IS_WIN:
        code = getattr(e, "winerror", None)
        if code is None and isinstance(e, OSError):
            return "Card removed" if win_disk_gone(dev) else f"Error: {e.strerror or e}"
        if code is not None:
            if code not in (995,) and win_disk_gone(dev):
                return "Card removed"
            return describe_win_error(code)
        return f"Error: {e}"
    gone = not os.path.exists(dev) or (is_blockdev(dev) and blockdev_size(dev) == 0)
    if isinstance(e, OSError):
        if gone or e.errno in (errno.ENODEV, errno.ENXIO, errno.ENOMEDIUM, errno.ENOENT):
            return "Card removed"
        if e.errno in (errno.EROFS, errno.EACCES, errno.EPERM):
            return "Write-protected (check lock switch)"
        if e.errno == errno.EBUSY:
            return "Card busy (used by another program)"
        if e.errno == errno.ENOSPC:
            return "Card full / smaller than image"
        if e.errno == errno.EIO:
            return "I/O error (faulty card or reader)"
        return f"Error: {e.strerror or e}"
    return f"Error: {e}"

def disable_pi_bluetooth(dtb_path):
    """On Pi 3 device trees the PL011 UART is reserved for Bluetooth, so Linux never
    turns it into a console and systemd / the login prompt print nowhere in QEMU.
    Flip /soc/serial@7e201000/bluetooth status "okay" -> "fail" (same length, in place),
    like the Pi's own disable-bt overlay. Only the temporary copy is edited."""
    def be32(o):
        return int.from_bytes(data[o:o + 4], "big")
    def cstr(o):
        return bytes(data[o:data.index(b"\0", o)]).decode(errors="replace")
    with open(dtb_path, "rb") as f:
        data = bytearray(f.read())
    if data[:4] != b"\xd0\x0d\xfe\xed":
        return False
    off_struct, off_strings = be32(8), be32(12)
    pos, path, changed = off_struct, [], False
    while pos + 4 <= len(data):
        tok = be32(pos); pos += 4
        if tok == 1:                                    # FDT_BEGIN_NODE
            end = data.index(b"\0", pos)
            path.append(bytes(data[pos:end]).decode(errors="replace"))
            pos = (end + 1 + 3) & ~3
        elif tok == 2:                                  # FDT_END_NODE
            if path:
                path.pop()
        elif tok == 3:                                  # FDT_PROP
            ln, nameoff = be32(pos), be32(pos + 4); pos += 8
            if (len(path) >= 2 and path[-1].split("@")[0] == "bluetooth"
                    and path[-2] == "serial@7e201000"
                    and cstr(off_strings + nameoff) == "status"
                    and data[pos:pos + ln] == b"okay\0"):
                data[pos:pos + 5] = b"fail\0"
                changed = True
            pos = (pos + ln + 3) & ~3
        elif tok == 4:                                  # FDT_NOP
            continue
        elif tok == 9:                                  # FDT_END
            break
        else:
            return False                                # unknown token: leave the file alone
    if changed:
        with open(dtb_path, "wb") as f:
            f.write(data)
    return changed

def kill_proc(proc):
    if proc is None or proc.poll() is not None:
        return
    for sig, wait in ((signal.SIGTERM, 5), (signal.SIGKILL, 3)):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            return
        try:
            proc.wait(timeout=wait)
            return
        except subprocess.TimeoutExpired:
            continue

# ------------------------------------------------------------------ device scanner (background)
class Scanner(QThread):
    cards = Signal(str)                       # JSON text only - never Python objects across threads

    def __init__(self):
        super().__init__()
        self.stop_ev = threading.Event()

    def cancel(self):
        self.stop_ev.set()

    def run(self):
        last = None
        while not self.stop_ev.is_set():
            try:
                c = list_cards()
                if c is not None and not self.stop_ev.is_set():
                    for d in c:
                        d["holds"] = sorted(d["holds"])
                    text = json.dumps(c, sort_keys=True)
                    if text != last:
                        last = text
                        self.cards.emit(text)
            except Exception:
                LOG.exception("scan failed")
            self.stop_ev.wait(SCAN_INTERVAL)

# ------------------------------------------------------------------ image hash
class HashJob(QThread):
    progress = Signal(int)
    done = Signal(bool, str, str)             # ok, message, sha256

    def __init__(self, path, size, mtime):
        super().__init__()
        self.path, self.size, self.mtime = path, size, mtime
        self.cancel_ev = threading.Event()

    def cancel(self):
        self.cancel_ev.set()

    def run(self):
        ok, msg, res = False, "Error", ""
        try:
            h, done, last = hashlib.sha256(), 0, 0
            with open(self.path, "rb") as f:
                while done < self.size:
                    if self.cancel_ev.is_set():
                        raise Cancelled()
                    buf = f.read(min(CHUNK, self.size - done))
                    if not buf:
                        raise UserError("Image file is shorter than expected (changed?)")
                    h.update(buf)
                    done += len(buf)
                    pct = int(done * 100 / self.size)
                    if pct != last:
                        last = pct
                        self.progress.emit(pct)
            st = os.stat(self.path)
            if st.st_size != self.size or st.st_mtime_ns != self.mtime:
                raise UserError("Image file changed while reading")
            ok, msg, res = True, "OK", h.hexdigest()
        except Cancelled:
            msg = "Stopped"
        except UserError as e:
            msg = str(e)
        except OSError as e:
            msg = f"Cannot read image: {e.strerror or e}"
        except Exception as e:
            LOG.exception("hash failed")
            msg = f"Error: {e}"
        finally:
            self.done.emit(ok, msg, res)

# ------------------------------------------------------------------ copy + verify (one per card)
class CopyJob(QThread):
    progress = Signal(str, str, int, str)     # key, "write"/"verify", percent, speed text
    done = Signal(str, bool, str, str)        # key, ok, message, time taken

    def __init__(self, card, image, img_info):
        super().__init__()
        self.card, self.image, self.img_info = card, image, img_info
        self.key, self.dev = card["key"], card["path"]
        self.cancel_ev = threading.Event()
        self.beat = time.monotonic()          # watchdog heartbeat
        self.cur = card
        self._thread_handle = None            # Windows: lets Stop break a blocked write
        self.t_write = self.t_verify = None   # seconds, shown when the card finishes

    def cancel(self):
        self.cancel_ev.set()
        if IS_WIN and self._thread_handle:
            k32.CancelSynchronousIo(self._thread_handle)

    def _check(self):
        self.beat = time.monotonic()
        if self.cancel_ev.is_set():
            raise Cancelled()

    def _emit_rate(self, phase, done, size, state):
        now = time.monotonic()
        if now - state[0] >= 0.5:
            mbps = (done - state[1]) / (now - state[0]) / 1e6
            state[0], state[1] = now, done
            self.progress.emit(self.key, phase, int(done * 100 / size), f"{mbps:.1f} MB/s")

    def _preflight(self, size):
        self._check()
        cur = card_by_path(self.dev)
        if cur is None:
            raise UserError("Card removed")
        if cur["key"] != self.key:
            raise UserError("A different card is in this slot - check and retry")
        if cur["ro"]:
            raise UserError("Write-protected (check lock switch)")
        if cur["size"] < size:
            raise UserError("Card too small")
        try:
            if image_location(self.image) in set(cur["holds"]):
                raise UserError("Image file is stored on this card")
        except OSError:
            raise UserError("Image file not readable")
        self.cur = cur
        if IS_WIN:
            return                            # Windows: volumes are locked + dismounted at open
        if cur["mounts"]:
            for m in cur["mounts"]:
                run(["umount", m], timeout=30)
            self._check()
            cur = card_by_path(self.dev)
            if cur is None:
                raise UserError("Card removed")
            if cur["mounts"]:
                raise UserError("Card in use - close file manager windows on it")

    def run(self):
        ok, msg = False, "Error"
        LOG.info("copy start %s", self.dev)
        try:
            if IS_WIN:
                self._thread_handle = k32.OpenThread(0x0001, False, threading.get_native_id())
            size, mtime, img_hash = self.img_info
            self._preflight(size)
            copy = self._copy_windows if IS_WIN else self._copy_linux
            ok, msg = copy(size, mtime, img_hash)
        except Exception as e:
            msg = "Stopped" if self.cancel_ev.is_set() and not isinstance(e, UserError) \
                else describe_error(e, self.dev)
            if not isinstance(e, (Cancelled, UserError)):
                LOG.warning("copy error %s: %s", self.dev, traceback.format_exc().strip())
        finally:
            if self._thread_handle:
                h, self._thread_handle = self._thread_handle, None
                _w_close(h)
            times = ""
            if self.t_write is not None:
                times = fmt_dur(self.t_write) + "  /  " + (
                    fmt_dur(self.t_verify) if self.t_verify is not None else "-")
            LOG.info("copy end %s: %s %s", self.dev, msg, times)
            self.done.emit(self.key, ok, msg, times)

    def _check_image_unchanged(self, size, mtime):
        st = os.stat(self.image)
        if st.st_size != size or st.st_mtime_ns != mtime:
            raise UserError("Image file changed during copy")

    def _result(self, digest, img_hash):
        if digest == img_hash:
            return True, "Done ✔"
        return False, "Verify FAILED ✘ (bad or fake card?)"

    # ---------------- Linux: block device
    def _copy_linux(self, size, mtime, img_hash):
        fd = None
        try:
            # WRITE (O_EXCL: fails if anything else has the card open/mounted)
            fd = os.open(self.dev, os.O_WRONLY | os.O_EXCL | os.O_DSYNC | os.O_CLOEXEC)
            written, t0 = 0, time.monotonic()
            rate = [t0, 0]
            with open(self.image, "rb") as src:
                while written < size:
                    self._check()
                    buf = src.read(min(CHUNK, size - written))
                    if not buf:
                        raise UserError("Image file ended early (changed during copy?)")
                    write_all(fd, buf)
                    written += len(buf)
                    self._emit_rate("write", written, size, rate)
            self._check()
            os.fsync(fd)
            try:
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            except OSError:
                pass
            f, fd = fd, None
            os.close(f)
            self.t_write = time.monotonic() - t0
            avg_w = size / max(self.t_write, 1e-6) / 1e6
            self._check_image_unchanged(size, mtime)
            self.progress.emit(self.key, "write", 0, f"{avg_w:.1f} MB/s avg")

            # VERIFY (read back from the card, not from RAM cache)
            if is_blockdev(self.dev):
                run(["blockdev", "--flushbufs", self.dev], timeout=30)
            self._check()
            h, done, t1 = hashlib.sha256(), 0, time.monotonic()
            rate = [t1, 0]
            vfd = os.open(self.dev, os.O_RDONLY | os.O_CLOEXEC)
            try:
                try:
                    os.posix_fadvise(vfd, 0, 0, os.POSIX_FADV_DONTNEED)
                except OSError:
                    pass
                while done < size:
                    self._check()
                    buf = os.read(vfd, min(CHUNK, size - done))
                    if not buf:
                        raise OSError(errno.EIO, "card returned less data than written")
                    h.update(buf)
                    done += len(buf)
                    self._emit_rate("verify", done, size, rate)
            finally:
                os.close(vfd)
            self.t_verify = time.monotonic() - t1
            avg_v = size / max(self.t_verify, 1e-6) / 1e6
            self.progress.emit(self.key, "verify", 100, f"{avg_v:.1f} MB/s avg")
            result = self._result(h.hexdigest(), img_hash)
            if is_blockdev(self.dev):
                run(["blockdev", "--rereadpt", self.dev], timeout=15)
            return result
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass

    # ---------------- Windows: \\.\PhysicalDriveN
    def _copy_windows(self, size, mtime, img_hash):
        align = max(int(self.cur.get("sector") or 512), 4096)   # length/offset/buffer alignment
        locks, h, buf = [], None, None
        try:
            # 1. lock + dismount every drive letter on this card (Explorer may hold it briefly)
            for letter in self.cur.get("mounts") or []:
                vh = _w_open(rf"\\.\{letter}", GENERIC_READ | GENERIC_WRITE)
                locks.append(vh)
                for attempt in range(20):
                    try:
                        _ioctl(vh, FSCTL_LOCK_VOLUME)
                        break
                    except OSError:
                        if attempt == 19:
                            raise UserError(f"Drive {letter} is in use - close Explorer "
                                            f"windows and files on it, then retry")
                        self._check()
                        time.sleep(0.25)
                _ioctl(vh, FSCTL_DISMOUNT_VOLUME)
            self._check()

            # 2. raw, uncached, write-through handle to the whole disk
            h = _w_open(self.dev, GENERIC_READ | GENERIC_WRITE,
                        FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH)
            buf = k32.VirtualAlloc(None, CHUNK, 0x3000, 0x04)    # page-aligned buffer
            if not buf:
                raise MemoryError("cannot allocate I/O buffer")

            def seek(pos):
                if not k32.SetFilePointerEx(h, pos, None, 0):
                    raise WinErr(_lasterr(), "seek")

            def io(fn, n, what):
                got = ctypes.c_ulong(0)
                if not fn(h, buf, n, ctypes.byref(got), None):
                    raise WinErr(_lasterr(), what)
                return got.value

            # 3. write. The first 1 MiB (partition table) goes LAST, so Windows can never
            #    see - and auto-mount - a half-written card.
            head = min(size, 1 << 20)
            written, t0 = 0, time.monotonic()
            rate = [t0, 0]
            with open(self.image, "rb") as src:
                for start, end in ((head, size), (0, head)):
                    pos = start
                    src.seek(pos)
                    while pos < end:
                        self._check()
                        n = min(CHUNK, end - pos)
                        data = src.read(n)
                        if len(data) != n:
                            raise UserError("Image file ended early (changed during copy?)")
                        n_al = -(-n // align) * align
                        ctypes.memmove(buf, data, n)
                        if n_al > n:
                            ctypes.memset(buf + n, 0, n_al - n)       # pad the last sector
                        seek(pos)
                        if io(k32.WriteFile, n_al, "write") != n_al:
                            raise OSError(errno.EIO, "short write")
                        pos += n
                        written += n
                        self._emit_rate("write", written, size, rate)
            self._check()
            if not k32.FlushFileBuffers(h):
                raise WinErr(_lasterr(), "flush")
            self.t_write = time.monotonic() - t0
            avg_w = size / max(self.t_write, 1e-6) / 1e6
            self._check_image_unchanged(size, mtime)
            self.progress.emit(self.key, "write", 0, f"{avg_w:.1f} MB/s avg")

            # 4. verify - uncached handle, so this really reads the card
            hsh, done, t1 = hashlib.sha256(), 0, time.monotonic()
            rate = [t1, 0]
            seek(0)
            while done < size:
                self._check()
                n = min(CHUNK, size - done)
                n_al = -(-n // align) * align
                if io(k32.ReadFile, n_al, "read") < n:
                    raise OSError(errno.EIO, "card returned less data than written")
                hsh.update(ctypes.string_at(buf, n))
                done += n
                self._emit_rate("verify", done, size, rate)
            self.t_verify = time.monotonic() - t1
            avg_v = size / max(self.t_verify, 1e-6) / 1e6
            self.progress.emit(self.key, "verify", 100, f"{avg_v:.1f} MB/s avg")
            try:
                _ioctl(h, IOCTL_DISK_UPDATE_PROPERTIES)            # let Windows see new partitions
            except OSError:
                pass
            return self._result(hsh.hexdigest(), img_hash)
        finally:
            if buf:
                k32.VirtualFree(buf, 0, 0x8000)
            _w_close(h)
            for vh in locks:
                try:
                    _ioctl(vh, FSCTL_UNLOCK_VOLUME)
                except OSError:
                    pass
                _w_close(vh)

# ------------------------------------------------------------------ source card -> image (card-to-card mode)
HEAD_BYTES = 1 << 20                 # first 1 MiB: MBR / GPT header + partition entries

def partition_end(head, disk_size, sector=512):
    """Bytes from the start of the card to the end of its last partition (+1 MiB margin,
    capped at the card size). None if there is no partition table we can trust."""
    if len(head) < 1024 or head[510:512] != b"\x55\xaa":
        return None
    ends, gpt = [], False
    for i in range(4):
        e = head[446 + 16 * i: 462 + 16 * i]
        start, count = struct.unpack_from("<II", e, 8)
        if e[4] == 0xEE:
            gpt = True
        elif e[4] and count:
            ends.append((start + count) * sector)      # extended partition covers its logicals
    if gpt:
        hdr = head[sector: sector + 92]
        if hdr[:8] != b"EFI PART":
            return None
        ent_lba, n, esz = struct.unpack_from("<QII", hdr, 72)
        if not (128 <= esz <= 1024) or n > 1024:
            return None
        ends = []
        for k in range(n):
            o = ent_lba * sector + k * esz
            if o + esz > len(head):
                return None                             # entries beyond what we read
            ent = head[o: o + esz]
            if ent[:16] == bytes(16):
                continue                                # unused entry
            ends.append((struct.unpack_from("<Q", ent, 40)[0] + 1) * sector)
    if not ends:
        return None
    return min(max(ends) + (1 << 20), disk_size)

class ReadJob(QThread):
    """Reads the source card once into an image file, hashing it on the way."""
    progress = Signal(int, str)               # percent, speed text
    done = Signal(bool, str, str, str, str)   # ok, message, sha256, size (text), time taken

    def __init__(self, card, out_path, whole):
        super().__init__()
        self.card, self.key, self.dev = card, card["key"], card["path"]
        self.out_path, self.whole = out_path, whole
        self.cancel_ev = threading.Event()
        self.beat = time.monotonic()
        self._thread_handle = None

    def cancel(self):
        self.cancel_ev.set()
        if IS_WIN and self._thread_handle:
            k32.CancelSynchronousIo(self._thread_handle)

    def _check(self):
        self.beat = time.monotonic()
        if self.cancel_ev.is_set():
            raise Cancelled()

    def _preflight(self):
        self._check()
        cur = card_by_path(self.dev)
        if cur is None or cur["key"] != self.key:
            raise UserError("Source card removed or changed")
        out_dir = os.path.dirname(os.path.abspath(self.out_path))
        if image_location(out_dir) in set(cur["holds"]):
            raise UserError("Can't save the image onto the source card itself")
        if not IS_WIN:
            for m in cur["mounts"]:
                run(["umount", m], timeout=30)
            self._check()
            cur = card_by_path(self.dev)
            if cur is None:
                raise UserError("Source card removed")
            if cur["mounts"]:
                raise UserError("Source card in use - close file manager windows on it")
        return cur

    def _plan_size(self, head, cur):
        size = cur["size"]
        if not self.whole:
            size = partition_end(head, cur["size"], 512) or cur["size"]
        free = shutil.disk_usage(os.path.dirname(os.path.abspath(self.out_path))).free
        if free < size + (256 << 20):
            raise UserError(f"Not enough free space on the PC: need {size / 1e9:.1f} GB, "
                            f"have {free / 1e9:.1f} GB. Tick 'Also save as .img' to pick another drive.")
        LOG.info("read %s: %.2f GB (%s)", self.dev, size / 1e9, "whole card" if self.whole else "partitions")
        return size

    def run(self):
        ok, msg, sha, size, took = False, "Error", "", 0, ""
        LOG.info("read start %s -> %s", self.dev, self.out_path)
        t0 = time.monotonic()
        try:
            if IS_WIN:
                self._thread_handle = k32.OpenThread(0x0001, False, threading.get_native_id())
            cur = self._preflight()
            reader = self._read_windows if IS_WIN else self._read_linux
            sha, size = reader(cur)
            ok, msg = True, "Source read ✔"
            took = fmt_dur(time.monotonic() - t0)
        except Exception as e:
            if self.cancel_ev.is_set() and not isinstance(e, UserError):
                msg = "Stopped"
            elif isinstance(e, UserError):
                msg = str(e)
            else:
                msg = describe_error(e, self.dev)
                if msg == "Card removed":
                    msg = "Source card removed"
                LOG.warning("read error %s: %s", self.dev, traceback.format_exc().strip())
        finally:
            if not ok:
                try:
                    os.remove(self.out_path)            # never leave a half image behind
                except OSError:
                    pass
            if self._thread_handle:
                h, self._thread_handle = self._thread_handle, None
                _w_close(h)
            LOG.info("read end %s: %s %s", self.dev, msg, took)
            self.done.emit(ok, msg, sha, str(size), took)

    def _stream(self, read_at, size):
        """read_at(offset, n) -> bytes (exactly n). Writes the image and returns sha256."""
        h, done, rate = hashlib.sha256(), 0, [time.monotonic(), 0]
        with open(self.out_path, "wb") as out:
            while done < size:
                self._check()
                n = min(CHUNK, size - done)
                data = read_at(done, n)
                if len(data) < n:
                    raise OSError(errno.EIO, "source card returned less data than expected")
                out.write(data)
                h.update(data)
                done += n
                now = time.monotonic()
                if now - rate[0] >= 0.5:
                    mbps = (done - rate[1]) / (now - rate[0]) / 1e6
                    rate[0], rate[1] = now, done
                    self.progress.emit(int(done * 100 / size), f"{mbps:.1f} MB/s")
            out.flush()
            os.fsync(out.fileno())
        self.progress.emit(100, "")
        return h.hexdigest()

    def _read_linux(self, cur):
        fd = os.open(self.dev, os.O_RDONLY | os.O_EXCL | os.O_CLOEXEC)
        try:
            try:
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            except OSError:
                pass
            head = os.pread(fd, HEAD_BYTES, 0)
            size = self._plan_size(head, cur)

            def read_at(off, n):
                parts, got = [], 0
                while got < n:
                    b = os.pread(fd, n - got, off + got)
                    if not b:
                        break
                    parts.append(b); got += len(b)
                return b"".join(parts)
            return self._stream(read_at, size), size
        finally:
            os.close(fd)

    def _read_windows(self, cur):
        sector = int(cur.get("sector") or 512)
        locks, h, buf = [], None, None
        try:
            # lock (not dismount) every drive letter: nothing can write while we read
            for letter in cur.get("mounts") or []:
                vh = _w_open(rf"\\.\{letter}", GENERIC_READ | GENERIC_WRITE)
                locks.append(vh)
                for attempt in range(20):
                    try:
                        _ioctl(vh, FSCTL_LOCK_VOLUME)
                        break
                    except OSError:
                        if attempt == 19:
                            raise UserError(f"Source drive {letter} is in use - close Explorer "
                                            f"windows and files on it, then retry")
                        self._check()
                        time.sleep(0.25)
            h = _w_open(self.dev, GENERIC_READ, FILE_FLAG_NO_BUFFERING)
            buf = k32.VirtualAlloc(None, CHUNK, 0x3000, 0x04)
            if not buf:
                raise MemoryError("cannot allocate I/O buffer")

            def read_at(off, n):
                n_al = -(-n // sector) * sector
                if not k32.SetFilePointerEx(h, off, None, 0):
                    raise WinErr(_lasterr(), "seek")
                got = ctypes.c_ulong(0)
                if not k32.ReadFile(h, buf, n_al, ctypes.byref(got), None):
                    raise WinErr(_lasterr(), "read")
                return ctypes.string_at(buf, min(n, got.value))

            head = read_at(0, min(HEAD_BYTES, cur["size"]))
            size = self._plan_size(head, cur)
            return self._stream(read_at, size), size
        finally:
            if buf:
                k32.VirtualFree(buf, 0, 0x8000)
            _w_close(h)
            for vh in locks:
                try:
                    _ioctl(vh, FSCTL_UNLOCK_VOLUME)
                except OSError:
                    pass
                _w_close(vh)

# ------------------------------------------------------------------ QEMU test boot
class BootJob(QThread):
    progress = Signal(str, str)               # key, text
    console = Signal(str, str)                # key, latest Pi console line
    done = Signal(str, bool, str)             # key, ok, message

    OK_MARKERS = ("login:", "reached target multi-user", "reached target graphical")
    FAIL_MARKERS = ("kernel panic",)

    def __init__(self, key, source, size, show_window, is_image):
        super().__init__()
        self.key, self.source, self.size = key, source, size
        self.show_window, self.is_image = show_window, is_image
        self.cancel_ev = threading.Event()
        name = "image" if is_image else os.path.basename(source)
        self.log_path = os.path.join(tempfile.gettempdir(), f"sdcopier_boot_{name}.log")

    def cancel(self):
        self.cancel_ev.set()

    def _check(self):
        if self.cancel_ev.is_set():
            raise Cancelled()

    def run(self):
        ok, msg, verdict = False, "Error", None
        tmp = proc = loop = None
        mnt, mounted = None, False
        tag = f"boot-{self.key}"
        try:
            for tool in ("qemu-img", "qemu-system-aarch64", "qemu-system-arm"):
                if not shutil.which(tool):
                    raise UserError("QEMU not installed: sudo apt install qemu-system-arm qemu-utils")
            tmp = tempfile.mkdtemp(prefix="sdboot_")
            mnt = os.path.join(tmp, "mnt")
            os.makedirs(mnt)
            self.progress.emit(self.key, "Reading boot files…")

            # 1. locate the boot partition (image file -> read-only loop device)
            if self.is_image:
                r = run(["losetup", "-f", "-P", "-r", "--show", self.source], timeout=30)
                if r.returncode != 0:
                    raise UserError("losetup failed: " + r.stderr.strip())
                loop = r.stdout.strip()
                add_cleanup(tag + "-loop", lambda l=loop: run(["losetup", "-d", l], 10))
                run(["udevadm", "settle", "--timeout=10"], timeout=15)
                boot_part = partition_path(loop, 1)
            else:
                cur = card_by_path(self.source)
                if cur is None or cur["key"] != self.key:
                    raise UserError("Card removed or changed")
                for m in cur["mounts"]:
                    run(["umount", m], timeout=30)
                boot_part = partition_path(self.source, 1)
            self._check()
            if not os.path.exists(boot_part):
                raise UserError("No boot partition (not a Raspberry Pi image?)")

            r = run(["mount", "-o", "ro", boot_part, mnt], timeout=30)
            if r.returncode != 0:
                raise UserError("Cannot mount boot partition: " + r.stderr.strip())
            mounted = True
            add_cleanup(tag + "-mnt", lambda m=mnt: run(["umount", "-l", m], 10))
            try:
                if os.path.exists(os.path.join(mnt, "kernel8.img")):        # 64-bit image
                    qemu, machine, kernel = "qemu-system-aarch64", "raspi3b", "kernel8.img"
                    dtbs = ["bcm2710-rpi-3-b-plus.dtb", "bcm2710-rpi-3-b.dtb"]
                elif os.path.exists(os.path.join(mnt, "kernel7.img")):      # 32-bit image
                    qemu, machine, kernel = "qemu-system-arm", "raspi2b", "kernel7.img"
                    dtbs = ["bcm2709-rpi-2-b.dtb"]
                else:
                    raise UserError("No Pi kernel (kernel8.img / kernel7.img) on boot partition")
                dtb = next((d for d in dtbs if os.path.exists(os.path.join(mnt, d))), None)
                if not dtb:
                    raise UserError(f"Device tree not found ({', '.join(dtbs)})")
                shutil.copy(os.path.join(mnt, kernel), tmp)
                shutil.copy(os.path.join(mnt, dtb), tmp)
                if disable_pi_bluetooth(os.path.join(tmp, dtb)):
                    LOG.info("boot test: freed PL011 from Bluetooth for the serial console")
            finally:
                if run(["umount", mnt], timeout=30).returncode != 0:
                    run(["umount", "-l", mnt], timeout=10)
                mounted = False
                remove_cleanup(tag + "-mnt")
            if loop:
                run(["losetup", "-d", loop], timeout=10)
                remove_cleanup(tag + "-loop")
                loop = None
            self._check()

            # 2. copy-on-write overlay: the source is only READ, never changed.
            #    QEMU needs the SD size to be a power of 2, so round up.
            vsize = 1 << (self.size - 1).bit_length()
            overlay = os.path.join(tmp, "overlay.qcow2")
            r = run(["qemu-img", "create", "-f", "qcow2", "-b", os.path.abspath(self.source),
                     "-F", "raw", overlay, str(vsize)], timeout=60)
            if r.returncode != 0:
                raise UserError("qemu-img failed: " + r.stderr.strip())

            # 3. boot it (low priority so the PC stays responsive) and watch the console
            cmd = ["nice", "-n", "10", qemu, "-M", machine, "-m", "1G",
                   "-kernel", os.path.join(tmp, kernel), "-dtb", os.path.join(tmp, dtb),
                   "-drive", f"file={overlay},if=sd,format=qcow2",
                   # earlycon prints kernel messages from the very first moment, so a
                   # hang is visible in the log. No network device: it is not needed for a
                   # boot test and QEMU's usb-net floods the log on the raspi machines.
                   # Newer Pi kernels call the PL011 port ttyAMA1 (older: ttyAMA0). Give both;
                   # the kernel uses whichever exists, so systemd + the login prompt reach us.
                   "-append", "earlycon=pl011,mmio32,0x3f201000 console=ttyAMA0,115200 "
                              "console=ttyAMA1,115200 "
                              "root=/dev/mmcblk0p2 rootfstype=ext4 rootwait rw loglevel=6 "
                              "dwc_otg.fiq_fsm_enable=0 dwc_otg.lpm_enable=0",
                   "-serial", "stdio", "-monitor", "none"]
            if self.show_window:
                cmd += ["-usb", "-device", "usb-kbd", "-device", "usb-mouse"]
            else:
                cmd += ["-display", "none"]
            LOG.info("qemu: %s", " ".join(cmd))
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL, start_new_session=True)
            add_cleanup(tag + "-qemu", lambda p=proc: kill_proc(p))

            sel = selectors.DefaultSelector()
            sel.register(proc.stdout, selectors.EVENT_READ)
            eof = False
            t0, last_emit, tail = time.monotonic(), -1, ""
            last_line, shown_line = "", ""
            with open(self.log_path, "w", errors="replace") as log:
                while True:
                    self._check()
                    if not eof:
                        for _k, _ in sel.select(timeout=1):
                            data = os.read(proc.stdout.fileno(), 4096)
                            if not data:
                                eof = True
                                sel.unregister(proc.stdout)
                                break
                            text = data.decode(errors="replace")
                            log.write(text)
                            log.flush()
                            tail = (tail + text.lower())[-4096:]
                            for ln in text.splitlines():
                                ln = ln.strip()
                                if ln and not ln.startswith("usbnet:"):
                                    last_line = ln
                    else:
                        time.sleep(0.5)
                    elapsed = int(time.monotonic() - t0)

                    if verdict is None:
                        if any(m in tail for m in self.OK_MARKERS):
                            verdict = (True, f"Booted OK in {elapsed}s")
                        elif any(m in tail for m in self.FAIL_MARKERS):
                            verdict = (False, "Kernel panic")
                        elif elapsed > BOOT_TIMEOUT:
                            verdict = (False, f"Timed out after {BOOT_TIMEOUT}s")
                        elif proc.poll() is not None:
                            verdict = (False, "QEMU exited early (see log)")
                        if verdict:
                            if not self.show_window:
                                break
                            self.progress.emit(self.key, ("Boots ✔" if verdict[0] else "No boot ✘")
                                               + " - close QEMU window")
                        elif elapsed != last_emit:
                            last_emit = elapsed
                            self.progress.emit(self.key, f"Booting… {elapsed}s (click to cancel)")
                            if last_line != shown_line:
                                shown_line = last_line
                                self.console.emit(self.key, last_line[:140])
                    elif proc.poll() is not None:
                        break                 # window mode: user closed QEMU
            ok, msg = verdict
        except Cancelled:
            ok, msg = verdict if verdict else (False, "Cancelled")
        except Exception as e:
            msg = describe_error(e, self.source) if not self.is_image else (
                str(e) if isinstance(e, UserError) else f"Error: {e}")
            if not isinstance(e, UserError):
                LOG.warning("boot error %s: %s", self.source, traceback.format_exc().strip())
        finally:
            kill_proc(proc)
            remove_cleanup(tag + "-qemu")
            if mounted and mnt:
                run(["umount", "-l", mnt], timeout=10)
                remove_cleanup(tag + "-mnt")
            if loop:
                run(["losetup", "-d", loop], timeout=10)
                remove_cleanup(tag + "-loop")
            if tmp:
                shutil.rmtree(tmp, ignore_errors=True)
            LOG.info("boot test %s: %s", self.source, msg)
            self.done.emit(self.key, ok, msg)

# ------------------------------------------------------------------ UI
STYLE = """
QWidget { font-family: "Ubuntu", "Segoe UI", sans-serif; font-size: 13px; color: #e6e8ee; }
QWidget#root { background: #14161c; }
QLabel#title { font-size: 22px; font-weight: 700; color: #ffffff; }
QLabel#subtitle { color: #8a90a2; }
QLabel#imgPill { background: #1f232d; border: 1px solid #2c3140; border-radius: 8px;
                 padding: 7px 12px; color: #c9cdd8; }
QLabel#summary { color: #8a90a2; padding-top: 4px; }
QPushButton { background: #232734; border: 1px solid #343a4c; border-radius: 8px;
              padding: 8px 18px; }
QPushButton:hover { background: #2c3142; }
QPushButton:pressed { background: #1c2030; }
QPushButton#primary { background: #3b82f6; border: none; color: white; font-weight: 600; }
QPushButton#primary:hover { background: #2563eb; }
QPushButton#danger { background: #7f1d1d; border: none; color: white; font-weight: 600; }
QPushButton#danger:hover { background: #991b1b; }
QPushButton#small { padding: 4px 10px; font-size: 12px; }
QPushButton:disabled { background: #2a2e3a; color: #666c7c; border: none; }
QTableWidget { background: #1a1d25; alternate-background-color: #1e222b;
               border: 1px solid #2a2f3c; border-radius: 10px;
               selection-background-color: #26324a; }
QTableWidget::item { padding: 6px; border: none; }
QHeaderView::section { background: #1a1d25; color: #8a90a2; border: none;
                       border-bottom: 1px solid #2a2f3c; padding: 10px 6px; font-weight: 600; }
QTableCornerButton::section { background: #1a1d25; border: none; }
QProgressBar { background: #262a35; border: none; border-radius: 6px; min-height: 14px;
               max-height: 14px; text-align: center; font-size: 11px; color: #ffffff; }
QProgressBar::chunk { border-radius: 6px;
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #3b82f6, stop:1 #22d3ee); }
QCheckBox { spacing: 8px; color: #c9cdd8; }
QCheckBox::indicator { width: 18px; height: 18px; border-radius: 5px;
                       border: 1px solid #4a5166; background: #1f232d; }
QCheckBox::indicator:checked { background: #3b82f6; border: 1px solid #3b82f6; }
QCheckBox::indicator:disabled { background: #2a2e3a; border: 1px solid #2a2e3a; }
QLabel#fieldLabel { color: #8a90a2; font-weight: 600; }
QRadioButton#seg { background: #1f232d; border: 1px solid #343a4c; padding: 7px 16px;
                   color: #c9cdd8; }
QRadioButton#seg:checked { background: #3b82f6; border: 1px solid #3b82f6; color: #ffffff;
                           font-weight: 600; }
QRadioButton#seg:disabled { color: #666c7c; }
QRadioButton#seg::indicator { width: 0; height: 0; }
QRadioButton#segL { background: #1f232d; border: 1px solid #343a4c; padding: 7px 16px;
                    color: #c9cdd8; border-top-left-radius: 8px; border-bottom-left-radius: 8px; }
QRadioButton#segR { background: #1f232d; border: 1px solid #343a4c; padding: 7px 16px;
                    color: #c9cdd8; border-top-right-radius: 8px; border-bottom-right-radius: 8px; }
QRadioButton#segL:checked, QRadioButton#segR:checked { background: #3b82f6; border: 1px solid #3b82f6;
                    color: #ffffff; font-weight: 600; }
QRadioButton#segL::indicator, QRadioButton#segR::indicator { width: 0; height: 0; }
QRadioButton#segL:disabled, QRadioButton#segR:disabled { color: #666c7c; }
QScrollBar:vertical { background: transparent; width: 10px; }
QScrollBar::handle:vertical { background: #343a4c; border-radius: 5px; min-height: 30px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QMessageBox { background: #1a1d25; }
QDialog, QFileDialog { background: #1a1d25; }
QListView, QTreeView, QLineEdit, QComboBox {
    background: #1f232d; color: #e6e8ee; border: 1px solid #343a4c; border-radius: 6px;
    selection-background-color: #3b82f6; selection-color: #ffffff; padding: 4px; }
QComboBox QAbstractItemView { background: #1f232d; color: #e6e8ee;
    selection-background-color: #3b82f6; }
QToolButton { background: #232734; border: 1px solid #343a4c; border-radius: 6px; padding: 4px; }
QToolButton:hover { background: #2c3142; }
QMenu { background: #1f232d; color: #e6e8ee; border: 1px solid #343a4c; }
QMenu::item:selected { background: #3b82f6; }
QToolTip { background: #232734; color: #e6e8ee; border: 1px solid #343a4c; }
"""

def dark_palette():
    p = QPalette()
    for role, c in ((QPalette.Window, "#1a1d25"), (QPalette.WindowText, "#e6e8ee"),
                    (QPalette.Base, "#1f232d"), (QPalette.AlternateBase, "#232734"),
                    (QPalette.Text, "#e6e8ee"), (QPalette.Button, "#232734"),
                    (QPalette.ButtonText, "#e6e8ee"), (QPalette.Highlight, "#3b82f6"),
                    (QPalette.HighlightedText, "#ffffff"), (QPalette.ToolTipBase, "#232734"),
                    (QPalette.ToolTipText, "#e6e8ee"), (QPalette.PlaceholderText, "#8a90a2"),
                    (QPalette.Link, "#60a5fa")):
        p.setColor(role, QColor(c))
    for role in (QPalette.Text, QPalette.ButtonText, QPalette.WindowText):
        p.setColor(QPalette.Disabled, role, QColor("#666c7c"))
    return p

GREEN, RED, YELLOW, GREY, WHITE = "#22c55e", "#ef4444", "#facc15", "#8a90a2", "#e6e8ee"
RED_WORDS = ("FAIL", "Error", "removed", "protected", "small", "busy", "Not responding",
             "I/O", "different", "stored on", "full", "in use", "not readable", "scan")

def status_color(text):
    if text.startswith(("Done", "Boots")):
        return GREEN
    if text in ("Ready", "Stopped", "Cancelled"):
        return GREY
    if text.startswith("Source"):
        return "#60a5fa" if "✔" not in text and "removed" not in text else (GREEN if "✔" in text else RED)
    if any(w in text for w in RED_WORDS):
        return RED
    return YELLOW

class CardRow:
    def __init__(self, card):
        self.card, self.key = card, card["key"]
        self.present = True
        self.used = False          # had a job -> keep row visible after removal
        self.copying = False
        self.booting = False
        self.job = None
        self.boot = None
        self.stalled = False
        self.is_source = False     # card-to-card mode: this card is the source (never written)

class MainWindow(QWidget):
    COLS = ["", "Device", "Model", "Size", "Bus" if IS_WIN else "USB", "Progress",
            "Write Speed", "Verify Speed", "Time (Write / Verify)", "Status", "Boot Test"]
    C_CB, C_PROG, C_TIME, C_STATUS, C_BOOT = 0, 5, 8, 9, 10

    def __init__(self):
        super().__init__()
        self.setObjectName("root")
        self.setWindowTitle(f"SD Card Multi-Copier v{APP_VERSION}")
        self.resize(1320, 600)
        self.image = None
        self.rows = {}                 # key -> CardRow (insertion ordered)
        self.threads = set()           # every QThread we started (kept alive until finished)
        self.hash_cache = {}           # (path, size, mtime) -> sha256
        self.hash_job = None
        self.pending = []
        self.img_boot = None
        self.read_job = None           # card-to-card: source being read
        self.src_key = None
        self._temp_image = None        # temp image of the source card (deleted afterwards)
        self._saved_image = None       # kept image (user ticked "Also save as .img")
        self._closing = False
        self._force_close = False
        self._last_sig = None

        title = QLabel("SD Card Multi-Copier"); title.setObjectName("title")
        subtitle = QLabel("Flash an image or clone an SD card to many SD cards at once, with verification")
        subtitle.setObjectName("subtitle")
        head = QVBoxLayout(); head.setSpacing(2)
        head.addWidget(title); head.addWidget(subtitle)

        self.img_label = QLabel("No image selected"); self.img_label.setObjectName("imgPill")
        self.btn_img = QPushButton("📂  Choose Image")
        self.btn_test_img = QPushButton("🧪  Test Image")
        self.chk_window = QCheckBox("Show emulator window")
        self.chk_window.setVisible(not IS_WIN)
        self.btn_clean = QPushButton("⟳  Clear List")
        self.btn_stop = QPushButton("■  Stop"); self.btn_stop.setObjectName("danger")
        self.btn_start = QPushButton("▶  Start Copy"); self.btn_start.setObjectName("primary")
        for b in (self.btn_img, self.btn_test_img, self.btn_clean, self.btn_stop, self.btn_start):
            b.setCursor(Qt.PointingHandCursor)
        self.btn_img.clicked.connect(self.choose_image)
        self.btn_test_img.clicked.connect(self.test_image)
        self.btn_clean.clicked.connect(self.clear_finished)
        self.btn_stop.clicked.connect(self.stop_all)
        self.btn_start.clicked.connect(self.start)
        self.btn_clean.setToolTip("Remove rows of cards that were unplugged")

        # source row: "Copy from: [Image file | SD card]"
        lbl_from = QLabel("Copy from:"); lbl_from.setObjectName("fieldLabel")
        self.rb_image = QRadioButton("🖼  Image file"); self.rb_image.setObjectName("segL")
        self.rb_card = QRadioButton("💾  SD card"); self.rb_card.setObjectName("segR")
        self.rb_image.setChecked(True)
        self.mode_group = QButtonGroup(self)
        self.mode_group.addButton(self.rb_image); self.mode_group.addButton(self.rb_card)
        for rb in (self.rb_image, self.rb_card):
            rb.setCursor(Qt.PointingHandCursor)
            rb.toggled.connect(self.on_mode_changed)
        seg = QHBoxLayout(); seg.setSpacing(0)
        seg.addWidget(self.rb_image); seg.addWidget(self.rb_card)

        self.cmb_src = QComboBox(); self.cmb_src.setMinimumWidth(320)
        self.cmb_src.setToolTip("The card to copy FROM. It is only read, never written.")
        self.cmb_src.currentIndexChanged.connect(self.on_source_changed)
        self.chk_smart = QCheckBox("Copy only partitions (faster)"); self.chk_smart.setChecked(True)
        self.chk_smart.setToolTip("Copies from the start of the card to the end of the last partition.\n"
                                  "Untick to copy every byte of the card.")
        self.chk_keep = QCheckBox("Also save as .img")
        self.chk_keep.setToolTip("Keep the source card's image on this PC as a backup.")

        src = QHBoxLayout(); src.setSpacing(10)
        src.addWidget(lbl_from); src.addLayout(seg); src.addSpacing(6)
        src.addWidget(self.btn_img); src.addWidget(self.img_label, 1)
        src.addWidget(self.cmb_src, 1); src.addWidget(self.chk_smart); src.addWidget(self.chk_keep)

        bar = QHBoxLayout(); bar.setSpacing(10)
        bar.addWidget(self.chk_window); bar.addWidget(self.btn_test_img); bar.addStretch(1)
        bar.addWidget(self.btn_clean); bar.addWidget(self.btn_stop); bar.addWidget(self.btn_start)

        self.table = QTableWidget(0, len(self.COLS))
        self.table.setHorizontalHeaderLabels(self.COLS)
        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(QHeaderView.Stretch)
        hh.setSectionResizeMode(0, QHeaderView.Fixed); self.table.setColumnWidth(0, 44)
        hh.setSectionResizeMode(self.C_TIME, QHeaderView.ResizeToContents)
        hh.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(48)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setFocusPolicy(Qt.NoFocus)

        self.summary = QLabel("Scanning for cards…"); self.summary.setObjectName("summary")

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 16); layout.setSpacing(14)
        layout.addLayout(head); layout.addLayout(src); layout.addLayout(bar)
        layout.addWidget(self.table, 1); layout.addWidget(self.summary)

        self.scanner = Scanner()
        self.scanner.cards.connect(self.on_cards)
        self._track(self.scanner)
        self.scanner.start()

        self.watchdog = QTimer(self)
        self.watchdog.timeout.connect(self.on_watchdog)
        self.watchdog.start(1000)
        self.gc_timer = QTimer(self)
        self.gc_timer.timeout.connect(self._collect_garbage)
        self.gc_timer.start(3000)
        self.on_mode_changed()

    # ---------------- helpers
    def _track(self, t):
        t.setParent(self)                    # Qt owns it -> never deleted by Python in another thread
        self.threads.add(t)
        t.finished.connect(self._reap)

    def _reap(self):
        t = self.sender()
        if t is not None:
            self.threads.discard(t)
            t.deleteLater()                  # freed in the window thread

    def _collect_garbage(self):
        gc.collect()                         # garbage is only ever collected in the window thread

    def _item(self, text, color=None):
        it = QTableWidgetItem(text)
        it.setForeground(QColor(color or WHITE))
        return it

    def _wrap(self, widget, center=False):
        holder = QWidget(); hl = QHBoxLayout(holder)
        hl.setContentsMargins(0 if center else 6, 0, 0 if center else 6, 0)
        hl.addWidget(widget)
        if center:
            hl.setAlignment(Qt.AlignCenter)
        return holder

    def row_index(self, row):
        return self.table.row(row.dev_item)

    def set_cell(self, row, col, text, color=None):
        idx = self.row_index(row)
        if idx < 0:
            return
        it = self.table.item(idx, col)
        if it is not None:
            it.setText(text)
            it.setForeground(QColor(color or WHITE))

    def set_status(self, row, text):
        self.set_cell(row, self.C_STATUS, text, status_color(text))

    def copying(self):
        return (self.hash_job is not None or self.read_job is not None
                or any(r.copying for r in self.rows.values()))

    def card_mode(self):
        return self.rb_card.isChecked()

    def booting(self):
        return self.img_boot is not None or any(r.booting for r in self.rows.values())

    def update_controls(self):
        busy = self.copying()
        self.btn_start.setEnabled(not busy and not self._closing)
        self.btn_stop.setEnabled(busy)
        self.btn_img.setEnabled(not busy and self.img_boot is None)
        for w in (self.rb_image, self.rb_card, self.cmb_src, self.chk_smart, self.chk_keep):
            w.setEnabled(not busy and self.img_boot is None)
        self.btn_test_img.setEnabled(self.image is not None and
                                     (self.img_boot is not None or not self.booting()))
        if IS_WIN:                                # QEMU boot test: Linux only for now
            self.btn_test_img.setEnabled(False)
            self.btn_test_img.setToolTip("Boot test is available on Linux only (for now)")
        for r in self.rows.values():
            r.cb.setEnabled(r.present and not r.copying and not r.is_source)
            if IS_WIN:
                r.btn.setEnabled(False)
                r.btn.setToolTip("Boot test is available on Linux only (for now)")
            elif r.booting:
                r.btn.setEnabled(True)            # click = cancel
            else:
                r.btn.setEnabled(r.present and not r.copying and not self.booting())

    def idle_summary(self):
        n = sum(r.present for r in self.rows.values())
        if n:
            self.summary.setText(f"{n} card{'s' if n != 1 else ''} detected   ·   log: {LOG_PATH}")
        else:
            self.summary.setText("No cards detected - insert cards (they appear automatically)")

    # ---------------- hot-plug
    def add_row(self, card):
        row = CardRow(card)
        r = self.table.rowCount()
        self.table.insertRow(r)
        row.cb = QCheckBox(); row.cb.setChecked(not card["ro"])
        self.table.setCellWidget(r, self.C_CB, self._wrap(row.cb, center=True))
        row.dev_item = self._item(display_name(card))
        self.table.setItem(r, 1, row.dev_item)
        self.table.setItem(r, 2, self._item(card["model"], GREY))
        self.table.setItem(r, 3, self._item(f"{card['size'] / 1e9:.1f} GB"))
        usb = card["usb"]
        self.table.setItem(r, 4, self._item(usb, YELLOW if "2.0" in usb or "1." in usb else GREEN))
        row.bar = QProgressBar(); row.bar.setValue(0)
        self.table.setCellWidget(r, self.C_PROG, self._wrap(row.bar))
        self.table.setItem(r, 6, self._item("-", GREY))
        self.table.setItem(r, 7, self._item("-", GREY))
        self.table.setItem(r, self.C_TIME, self._item("", GREY))
        self.table.setItem(r, self.C_STATUS, self._item("Ready", GREY))
        row.btn = QPushButton("🧪 Test Boot"); row.btn.setObjectName("small")
        row.btn.setCursor(Qt.PointingHandCursor)
        row.btn.clicked.connect(lambda _=False, k=row.key: self.test_boot(k))
        self.table.setCellWidget(r, self.C_BOOT, self._wrap(row.btn))
        self.rows[row.key] = row
        if card["ro"]:
            self.set_status(row, "Write-protected (check lock switch)")
        LOG.info("card inserted %s %s %.1f GB", card["path"], card["model"], card["size"] / 1e9)
        return row

    def remove_row(self, row):
        idx = self.row_index(row)
        if idx >= 0:
            self.table.removeRow(idx)
        self.rows.pop(row.key, None)

    def on_cards(self, text):
        if self._closing:
            return
        cards = json.loads(text)
        for c in cards:
            c["holds"] = set(c["holds"])
        sig = tuple(sorted((c["key"], c["ro"]) for c in cards))
        if sig == self._last_sig:
            return
        self._last_sig = sig
        new = {c["key"]: c for c in cards}
        for key, row in list(self.rows.items()):
            if key in new:
                if not row.present:                       # same card re-inserted
                    row.present = True
                    if not (row.copying or row.booting):
                        self.set_status(row, "Ready")
                row.card = new[key]
            elif row.present:
                row.present = False
                LOG.info("card removed %s", row.card["path"])
                if row.copying or row.booting or row.used:
                    if row.job:
                        row.job.cancel()
                    if row.boot:
                        row.boot.cancel()
                    self.set_status(row, "Card removed")
                    row.cb.setChecked(False)
                else:
                    self.remove_row(row)
        for key, card in new.items():
            if key not in self.rows:
                self.add_row(card)
        self.refresh_sources()
        if not self.copying():
            self.idle_summary()
        self.update_controls()

    def clear_finished(self):
        for row in list(self.rows.values()):
            if not row.present and not (row.copying or row.booting):
                self.remove_row(row)
            elif row.present and not (row.copying or row.booting):
                row.bar.setValue(0)
                self.set_cell(row, 6, "-", GREY); self.set_cell(row, 7, "-", GREY)
                self.set_cell(row, self.C_TIME, "", GREY)
                self.set_status(row, "Write-protected (check lock switch)" if row.card["ro"] else "Ready")
                row.btn.setText("🧪 Test Boot"); row.btn.setStyleSheet("")
        self.mark_source()
        self.idle_summary()
        self.update_controls()

    # ---------------- watchdog (UI thread, never blocks)
    def on_watchdog(self):
        now = time.monotonic()
        for row in self.rows.values():
            j = row.job
            if row.copying and j is not None and j.isRunning() and now - j.beat > STALL_SECS:
                if not row.stalled:
                    row.stalled = True
                    LOG.warning("card not responding %s", row.card["path"])
                    self.set_status(row, "Not responding - card/reader stuck, remove it")

    # ---------------- copy-from mode (image file / SD card)
    def on_mode_changed(self, *_):
        card = self.card_mode()
        self.btn_img.setVisible(not card)
        self.img_label.setVisible(not card)
        self.btn_test_img.setVisible(not card)
        self.chk_window.setVisible(not card and not IS_WIN)
        for w in (self.cmb_src, self.chk_smart, self.chk_keep):
            w.setVisible(card)
        self.refresh_sources()
        self.update_controls()

    def refresh_sources(self):
        """Fill the source dropdown with present cards, keeping the current choice."""
        keep = self.cmb_src.currentData()
        present = [r for r in self.rows.values() if r.present]
        self.cmb_src.blockSignals(True)
        self.cmb_src.clear()
        if not present:
            self.cmb_src.addItem("Insert the source SD card…", None)
        for r in present:
            self.cmb_src.addItem(f"{display_name(r.card)}   ·   {r.card['model'] or 'SD card'}"
                                 f"   ·   {r.card['size'] / 1e9:.1f} GB", r.key)
        idx = self.cmb_src.findData(keep) if keep else -1
        self.cmb_src.setCurrentIndex(idx if idx >= 0 else 0)
        self.cmb_src.blockSignals(False)
        self.on_source_changed()

    def on_source_changed(self, *_):
        if self.copying():
            return                      # the source is fixed while a copy is running
        self.src_key = self.cmb_src.currentData() if self.card_mode() else None
        self.mark_source()
        self.update_controls()

    def mark_source(self):
        for r in self.rows.values():
            was, now = r.is_source, (r.key == self.src_key and r.present)
            r.is_source = now
            if r.copying or r.booting:
                continue
            if now and not was:
                r.cb.setChecked(False)
                self.set_status(r, "Source 🔒 (read only)")
            elif was and not now:
                r.cb.setChecked(not r.card["ro"])
                self.set_status(r, "Write-protected (check lock switch)" if r.card["ro"] else "Ready")

    # ---------------- image
    def choose_image(self):
        # Qt's own dialog - never the native GTK one (see crash note in main()).
        user = os.environ.get("SUDO_USER")
        home = os.path.expanduser(f"~{user}") if user else os.path.expanduser("~")
        dlg = QFileDialog(self, "Select image", home, "Images (*.img *.iso);;All files (*)")
        dlg.setOption(QFileDialog.DontUseNativeDialog)
        dlg.setFileMode(QFileDialog.ExistingFile)
        places = [home] + [os.path.join(home, d) for d in ("Desktop", "Downloads", "Documents")]
        if IS_WIN:
            places += [f"{chr(c)}:/" for c in range(65, 91) if os.path.isdir(f"{chr(c)}:/")]
        else:
            places += [m for m in ("/media", "/mnt") if os.path.isdir(m)] + ["/"]
        dlg.setSidebarUrls([QUrl.fromLocalFile(x) for x in places if os.path.isdir(x)])
        dlg.resize(900, 540)
        path = dlg.selectedFiles()[0] if dlg.exec() and dlg.selectedFiles() else ""
        if not path:
            return
        err = self.check_image(path)
        if err:
            QMessageBox.warning(self, "Image problem", err)
            return
        self.image = path
        size_gb = os.path.getsize(path) / 1e9
        self.img_label.setText(f"🖼  {os.path.basename(path)}   ·   {size_gb:.2f} GB")
        self.btn_test_img.setText("🧪  Test Image"); self.btn_test_img.setStyleSheet("")
        self.update_controls()

    def check_image(self, path):
        if not os.path.isfile(path):
            return "Image file not found."
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as f:
                f.read(1)
        except OSError as e:
            return f"Cannot read image file: {e.strerror or e}"
        if size == 0:
            return "Image file is empty."
        kind = compressed_kind(path)
        if kind:
            return (f"This file is {kind}-compressed. Extract the .img first "
                    f"(for example: unxz file.img.xz or unzip file.zip).")
        return None

    # ---------------- copy
    def start(self):
        if self.copying():
            return
        if self.card_mode():
            return self.start_card_copy()
        if not self.image:
            QMessageBox.warning(self, "No image", "Choose an image file first."); return
        err = self.check_image(self.image)
        if err:
            QMessageBox.warning(self, "Image problem", err); return
        st = os.stat(self.image)
        rows = [r for r in self.rows.values()
                if r.present and r.cb.isChecked() and not r.copying and not r.booting]
        if not rows:
            QMessageBox.warning(self, "No cards", "Tick at least one available card."); return
        ok_rows = []
        for r in rows:
            if r.card["ro"]:
                self.set_status(r, "Write-protected (check lock switch)")
            elif r.card["size"] < st.st_size:
                self.set_status(r, "Card too small")
            else:
                ok_rows.append(r)
        if not ok_rows:
            QMessageBox.warning(self, "No usable cards", "None of the ticked cards can be written."); return
        names = "\n".join(f"{display_name(r.card)}  ({r.card['model']}, {r.card['size'] / 1e9:.1f} GB)"
                          for r in ok_rows)
        if QMessageBox.question(self, "Confirm",
                f"ALL DATA on these cards will be erased:\n\n{names}\n\nContinue?") != QMessageBox.Yes:
            return
        if self.copying():
            return
        self.pending = []
        for r in ok_rows:
            if not r.present:
                continue
            r.copying, r.used, r.stalled = True, True, False
            r.bar.setValue(0)
            self.set_cell(r, 6, "-", GREY); self.set_cell(r, 7, "-", GREY)
            self.set_cell(r, self.C_TIME, "", GREY)
            self.set_status(r, "Waiting for image check…")
            self.pending.append(r.key)
        self._batch_t0 = time.monotonic()
        ck = (self.image, st.st_size, st.st_mtime_ns)
        if ck in self.hash_cache:
            self.launch(self.image, (st.st_size, st.st_mtime_ns, self.hash_cache[ck]))
        else:
            self.summary.setText("Checking image…")
            self.hash_job = HashJob(self.image, st.st_size, st.st_mtime_ns)
            self._hash_ctx = (self.image, st.st_size, st.st_mtime_ns)
            self.hash_job.progress.connect(self.on_hash_progress)
            self.hash_job.done.connect(self.on_hash_done)
            self._track(self.hash_job)
            self.hash_job.start()
        self.update_controls()

    def on_hash_progress(self, p):
        self.summary.setText(f"Checking image… {p}%")

    def on_hash_done(self, ok, msg, sha):
        self.hash_job = None
        image, size, mtime = self._hash_ctx
        if not ok:
            for k in self.pending:
                row = self.rows.get(k)
                if row:
                    row.copying = False
                    self.set_status(row, msg)
            self.pending = []
            self.summary.setText(f"Image check failed: {msg}")
            self.update_controls()
            return
        self.hash_cache[(image, size, mtime)] = sha
        self.launch(image, (size, mtime, sha))

    def launch(self, image, info):
        started = 0
        for k in self.pending:
            row = self.rows.get(k)
            if row is None:
                continue
            if not row.present or not row.copying:
                row.copying = False
                if not row.present:
                    self.set_status(row, "Card removed")
                continue
            job = CopyJob(row.card, image, info)
            job.progress.connect(self.on_copy_progress)
            job.done.connect(self.on_copy_done)
            self._track(job)
            row.job = job
            self.set_status(row, "Starting…")
            job.start()
            started += 1
        self.summary.setText(f"Copying to {started} card(s)…" if started else "Nothing to copy")
        self.update_controls()

    # ---------------- card -> card(s)
    def start_card_copy(self):
        src = self.rows.get(self.src_key) if self.src_key else None
        if src is None or not src.present:
            QMessageBox.warning(self, "No source card", "Insert the source SD card and select it "
                                "in 'Copy from'."); return
        rows = [r for r in self.rows.values() if r.present and r.cb.isChecked() and not r.is_source
                and not r.copying and not r.booting]
        if not rows:
            QMessageBox.warning(self, "No target cards", "Tick at least one card to copy TO "
                                "(the source card can't be a target)."); return
        ok_rows = []
        for r in rows:
            if r.card["ro"]:
                self.set_status(r, "Write-protected (check lock switch)")
            else:
                ok_rows.append(r)
        if not ok_rows:
            QMessageBox.warning(self, "No usable cards", "None of the ticked cards can be written."); return

        # where the source image goes
        if self.chk_keep.isChecked():
            user = os.environ.get("SUDO_USER")
            home = os.path.expanduser(f"~{user}") if user else os.path.expanduser("~")
            name = time.strftime("sdcard-backup-%Y%m%d-%H%M.img")
            dlg = QFileDialog(self, "Save source card image as", os.path.join(home, name),
                              "Images (*.img)")
            dlg.setOption(QFileDialog.DontUseNativeDialog)
            dlg.setAcceptMode(QFileDialog.AcceptSave)
            dlg.setDefaultSuffix("img")
            dlg.resize(900, 540)
            if not dlg.exec() or not dlg.selectedFiles():
                return
            out, temp = dlg.selectedFiles()[0], False
        else:
            out = os.path.join(tempfile.gettempdir(),
                               f"sdcopier-source-{os.getpid()}-{int(time.time())}.img")
            temp = True

        smart = self.chk_smart.isChecked()
        names = "\n".join(f"{display_name(r.card)}  ({r.card['model']}, {r.card['size'] / 1e9:.1f} GB)"
                          for r in ok_rows)
        if QMessageBox.question(self, "Confirm card copy",
                f"COPY FROM (only read, not changed):\n{display_name(src.card)}  "
                f"({src.card['model']}, {src.card['size'] / 1e9:.1f} GB)\n"
                f"{'Partitions only' if smart else 'Every byte of the card'}\n\n"
                f"ALL DATA on these cards will be erased:\n\n{names}\n\nContinue?") != QMessageBox.Yes:
            return
        if self.copying() or not src.present:
            return

        self._batch_t0 = time.monotonic()
        self._temp_image = out if temp else None
        self._saved_image = None if temp else out
        if temp:
            add_cleanup("temp-image", lambda p=out: os.path.exists(p) and os.remove(p))
        self.pending = []
        for r in ok_rows:
            r.copying, r.used, r.stalled = True, True, False
            r.bar.setValue(0)
            self.set_cell(r, 6, "-", GREY); self.set_cell(r, 7, "-", GREY)
            self.set_cell(r, self.C_TIME, "", GREY)
            self.set_status(r, "Waiting for source…")
            self.pending.append(r.key)
        src.copying, src.used, src.stalled = True, True, False
        src.bar.setValue(0)
        self.set_cell(src, self.C_TIME, "", GREY)
        self.set_status(src, "Source: reading…")
        job = ReadJob(src.card, out, whole=not smart)
        job.progress.connect(self.on_read_progress)
        job.done.connect(self.on_read_done)
        self._track(job)
        self.read_job, src.job = job, job
        job.start()
        self.summary.setText(f"Reading source card {display_name(src.card)}…")
        self.update_controls()

    def on_read_progress(self, pct, speed):
        src = self.rows.get(self.src_key)
        if src is None or not src.copying:
            return
        src.stalled = False
        src.bar.setValue(pct)
        self.set_status(src, f"Source: {pct}%" + (f"  ·  {speed}" if speed else ""))
        self.summary.setText(f"Reading source card… {pct}%")

    def on_read_done(self, ok, msg, sha, size_text, took):
        self.read_job = None
        src = self.rows.get(self.src_key)
        if src is not None:
            src.copying, src.job, src.stalled = False, None, False
            if not ok and not src.present:
                msg = "Source card removed"
            self.set_status(src, msg if not ok else "Source ✔")
            self.set_cell(src, self.C_TIME, f"Read {took}" if ok else "", GREEN if ok else WHITE)
        if not ok:
            for k in self.pending:
                r = self.rows.get(k)
                if r:
                    r.copying = False
                    self.set_status(r, "Not started - source not read")
            self.pending = []
            self._cleanup_temp_image()
            self.summary.setText(f"Source card: {msg}")
            self.update_controls()
            return
        size = int(size_text)
        image = self._temp_image or self._saved_image
        for k in list(self.pending):
            r = self.rows.get(k)
            if r and r.card["size"] < size:
                r.copying = False
                self.set_status(r, f"Card too small (needs {size / 1e9:.2f} GB)")
                self.pending.remove(k)
        st = os.stat(image)
        self.launch(image, (st.st_size, st.st_mtime_ns, sha))
        if not any(self.rows[k].copying for k in self.pending if k in self.rows):
            self._finish_batch()

    def _cleanup_temp_image(self):
        if self._temp_image:
            try:
                os.remove(self._temp_image)
            except OSError:
                pass
            self._temp_image = None
            remove_cleanup("temp-image")

    def _finish_batch(self):
        done = [self.rows[k] for k in self.pending if k in self.rows]
        passed = sum(self.table.item(self.row_index(r), self.C_STATUS).text().startswith("Done")
                     for r in done if self.row_index(r) >= 0)
        total = fmt_dur(time.monotonic() - getattr(self, "_batch_t0", time.monotonic()))
        extra = f"   ·   image saved: {self._saved_image}" if self._saved_image else ""
        self.summary.setText(f"Finished in {total}  -  {passed} passed, {len(done) - passed} failed"
                             f"{extra}   ·   log: {LOG_PATH}")
        self.pending = []
        self._cleanup_temp_image()
        self._saved_image = None
        self.update_controls()

    def stop_all(self):
        if self.read_job:
            self.read_job.cancel()
        if self.hash_job:
            self.hash_job.cancel()
        for r in self.rows.values():
            if r.copying and r.job:
                r.job.cancel()
                self.set_status(r, "Stopping…")
        self.summary.setText("Stopping…")

    def on_copy_progress(self, key, phase, pct, speed):
        row = self.rows.get(key)
        if row is None or not row.copying:
            return
        row.stalled = False
        row.bar.setValue(pct)
        self.set_cell(row, 6 if phase == "write" else 7, speed)
        self.set_status(row, "Writing" if phase == "write" else "Verifying")

    def on_copy_done(self, key, ok, msg, times=""):
        row = self.rows.get(key)
        if row is None:
            return
        row.copying, row.job, row.stalled = False, None, False
        if not ok and not row.present:
            msg = "Card removed"
        self.set_status(row, msg)
        self.set_cell(row, self.C_TIME, times, GREEN if ok else WHITE)
        if ok:
            row.bar.setValue(100)
        if not self.copying():
            self._finish_batch()
        self.update_controls()

    # ---------------- test boot (one at a time, so the PC stays responsive)
    def test_boot(self, key):
        if IS_WIN:
            return
        row = self.rows.get(key)
        if row is None:
            return
        if row.booting:
            if row.boot:
                row.boot.cancel()
            row.btn.setText("Cancelling…")
            return
        if not row.present or row.copying:
            return
        if self.booting():
            QMessageBox.information(self, "Busy", "Another boot test is running. Wait or cancel it.")
            return
        row.booting = True
        row.btn.setText("Starting…"); row.btn.setStyleSheet("")
        job = BootJob(key, row.card["path"], row.card["size"], self.chk_window.isChecked(), False)
        job.progress.connect(self.on_boot_progress)
        job.console.connect(self.on_boot_console)
        job.done.connect(self.on_boot_done)
        self._track(job)
        row.boot = job
        job.start()
        self.update_controls()

    def test_image(self):
        if IS_WIN:
            return
        if self.img_boot is not None:
            self.img_boot.cancel()
            self.btn_test_img.setText("Cancelling…")
            return
        if not self.image:
            QMessageBox.warning(self, "No image", "Choose an image file first."); return
        if self.booting():
            QMessageBox.information(self, "Busy", "Another boot test is running. Wait or cancel it.")
            return
        err = self.check_image(self.image)
        if err:
            QMessageBox.warning(self, "Image problem", err); return
        self.btn_test_img.setText("Starting…"); self.btn_test_img.setStyleSheet("")
        job = BootJob(IMAGE_KEY, self.image, os.path.getsize(self.image),
                      self.chk_window.isChecked(), True)
        job.progress.connect(self.on_boot_progress)
        job.console.connect(self.on_boot_console)
        job.done.connect(self.on_boot_done)
        self._track(job)
        self.img_boot = job
        job.start()
        self.update_controls()

    def on_boot_progress(self, key, text):
        if key == IMAGE_KEY:
            if self.img_boot is not None:
                self.btn_test_img.setText(text)
            return
        row = self.rows.get(key)
        if row and row.booting:
            row.btn.setText(text)

    def on_boot_console(self, key, line):
        if line and not self.copying():
            self.summary.setText(f"Pi console:  {line}")

    def on_boot_done(self, key, ok, msg):
        color = GREEN if ok else (GREY if msg == "Cancelled" else RED)
        label = "Boots ✔" if ok else ("Cancelled" if msg == "Cancelled" else "No boot ✘")
        if key == IMAGE_KEY:
            log = self.img_boot.log_path if self.img_boot else ""
            self.img_boot = None
            self.btn_test_img.setText(f"Image: {label}")
            self.btn_test_img.setStyleSheet(f"color: {color};")
            self.summary.setText(f"Image test: {msg}   ·   boot log: {log}")
        else:
            row = self.rows.get(key)
            if row is None:
                self.update_controls()
                return
            log = row.boot.log_path if row.boot else ""
            row.booting, row.boot = False, None
            row.btn.setText(label)
            row.btn.setStyleSheet(f"color: {color};")
            row.btn.setToolTip(f"{msg}\nLog: {log}")
            self.summary.setText(f"{row.card['path']}: {msg}   ·   boot log: {log}")
        self.update_controls()

    # ---------------- safe exit (never hangs)
    def force_close(self):
        self._force_close = True
        self.close()

    def closeEvent(self, ev):
        if self._closing:
            ev.accept()
            return
        if self.copying() and not self._force_close:
            if QMessageBox.question(self, "Copy in progress",
                    "Cards are still being written.\nStop and exit? "
                    "Those cards will be incomplete and must be copied again.") != QMessageBox.Yes:
                ev.ignore()
                return
        self._closing = True
        LOG.info("closing: stopping %d thread(s)", sum(t.isRunning() for t in self.threads))
        self.summary.setText("Stopping jobs…")
        self.watchdog.stop()
        for t in list(self.threads):
            try:
                t.cancel()
            except Exception:
                pass
        deadline = time.monotonic() + CLOSE_WAIT
        while time.monotonic() < deadline and any(t.isRunning() for t in list(self.threads)):
            QApplication.processEvents()
            time.sleep(0.05)
        stuck = [t for t in list(self.threads) if t.isRunning()]
        run_cleanups()
        if stuck:
            # A thread is blocked inside the kernel on a dead card. It cannot be
            # interrupted from Python, so exit the process instead of freezing.
            LOG.error("%d thread(s) stuck in kernel I/O - forcing exit", len(stuck))
            logging.shutdown()
            os._exit(0)
        ev.accept()

# ------------------------------------------------------------------ startup
# ------------------------------------------------------------------ app icon (128 px PNG, embedded)
ICON_PNG_B64 = """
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
"""

def app_icon():
    import base64
    from PySide6.QtGui import QIcon, QPixmap
    pm = QPixmap()
    pm.loadFromData(base64.b64decode("".join(ICON_PNG_B64.split())), "PNG")
    return QIcon(pm)

_mutex = None

def is_admin():
    if IS_WIN:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0

def relaunch_as_admin():
    """Windows: restart this program with the UAC 'Run as administrator' prompt."""
    import subprocess as sp
    if getattr(sys, "frozen", False):
        exe, args = sys.executable, sys.argv[1:]
    else:
        exe, args = sys.executable, [os.path.abspath(sys.argv[0])] + sys.argv[1:]
    try:
        r = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, sp.list2cmdline(args), None, 1)
        return r > 32
    except Exception:
        return False

def acquire_lock():
    global _mutex
    if IS_WIN:
        _mutex = k32.CreateMutexW(None, False, "Global\\SDCardMultiCopier")
        return _mutex if _mutex and _lasterr() != 183 else None    # 183 = already exists
    d = "/run" if os.access("/run", os.W_OK) else tempfile.gettempdir()
    try:
        f = open(os.path.join(d, "sdcopier.lock"), "w")
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return f
    except OSError:
        return None

def main():
    if IS_WIN:
        if not is_admin() and relaunch_as_admin():
            return 0                          # the elevated copy takes over
    else:
        rc = _linux_env()
        if rc:
            return rc
    return _run_app()

def _linux_env():
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
            or os.environ.get("QT_QPA_PLATFORM")):
        print("No display found. Start it with:  sudo -E ./SDCopier", file=sys.stderr)
        return 1
    os.environ.setdefault("QT_LOGGING_RULES", "qt.qpa.*=false")
    # v5.1 crash fix: an empty theme makes Qt auto-pick the GTK3 theme on Ubuntu,
    # which loads the system GTK/GLib into the process next to the GLib bundled
    # by PyInstaller -> heap corruption ("free(): invalid pointer"). Force Qt's
    # own generic theme and keep GTK, dconf, portals and the a11y bus out.
    os.environ["QT_QPA_PLATFORMTHEME"] = "generic"
    os.environ["GTK_USE_PORTAL"] = "0"
    os.environ["NO_AT_BRIDGE"] = "1"
    os.environ["GSETTINGS_BACKEND"] = "memory"
    if os.geteuid() == 0:
        # sudo -E keeps the user's /run/user/1000 -> give root its own runtime dir
        rt = os.environ.get("XDG_RUNTIME_DIR")
        try:
            foreign = rt and os.stat(rt).st_uid != 0
        except OSError:
            foreign = True
        if foreign:
            rt = "/tmp/runtime-root"
            os.makedirs(rt, mode=0o700, exist_ok=True)
            os.chmod(rt, 0o700)
            os.environ["XDG_RUNTIME_DIR"] = rt
        os.environ.pop("DBUS_SESSION_BUS_ADDRESS", None)
    if "QT_QPA_PLATFORM" not in os.environ and os.environ.get("DISPLAY"):
        if ctypes.util.find_library("xcb-cursor"):
            os.environ["QT_QPA_PLATFORM"] = "xcb"      # normal title bar (close/min/max)
        else:
            LOG.warning("libxcb-cursor0 missing: sudo apt install libxcb-cursor0")
    return 0

def _run_app():
    def excepthook(t, v, tb):
        LOG.error("unhandled error: %s", "".join(traceback.format_exception(t, v, tb)))
    sys.excepthook = excepthook
    threading.excepthook = lambda a: LOG.error("thread error: %s", "".join(
        traceback.format_exception(a.exc_type, a.exc_value, a.exc_traceback)))

    app = QApplication(sys.argv)
    import PySide6
    if sys.version_info < (3, 11) and PySide6.__version__.startswith("6.12"):
        # PySide6 6.12 corrupts memory on Python 3.10 as soon as a second thread
        # runs ("free(): invalid pointer" mid-copy). Refuse instead of crashing later.
        text = (f"PySide6 {PySide6.__version__} has a crash bug on Python "
                f"{sys.version.split()[0]}.\n\nFix it with:\n"
                f"  pip install \"PySide6==6.11.0\"\nthen rebuild the app.")
        LOG.error(text.replace("\n", " "))
        QMessageBox.critical(None, "Unsupported Qt version", text)
        return 1
    if IS_WIN:
        try:    # taskbar shows our icon, not the Python one
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("SDCopier.MultiCopier")
        except Exception:
            pass
    app.setWindowIcon(app_icon())
    app.setStyle("Fusion")
    app.setPalette(dark_palette())
    app.setStyleSheet(STYLE)
    gc.disable()        # automatic GC could run in a worker thread; the window runs it instead
    if not is_admin():
        if IS_WIN:
            QMessageBox.critical(None, "Administrator needed",
                                 "Writing SD cards needs administrator rights.\n\n"
                                 "Right-click SDCopier.exe and choose 'Run as administrator'.")
        else:
            QMessageBox.critical(None, "Root needed",
                                 "Writing SD cards needs root.\n\nStart it with:\n  sudo -E ./SDCopier")
        return 1
    lock = acquire_lock()
    if lock is None:
        QMessageBox.warning(None, "Already running", "SD Card Multi-Copier is already open.")
        return 1

    LOG.info("SD Card Multi-Copier v%s started", APP_VERSION)
    win = MainWindow()
    win.show()

    # Ctrl+C / kill -> clean close. The timer lets Python run signal handlers.
    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: QTimer.singleShot(0, win.force_close))
    tick = QTimer(); tick.timeout.connect(lambda: None); tick.start(250)

    rc = app.exec()
    if any(t.isRunning() for t in list(win.threads)):
        run_cleanups()
        logging.shutdown()
        os._exit(rc)
    run_cleanups()
    LOG.info("exit")
    return rc

if __name__ == "__main__":
    sys.exit(main())
