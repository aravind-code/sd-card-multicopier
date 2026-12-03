<p align="center">
  <img src="sdcopier.png" width="110" alt="SD Card Multi-Copier icon">
</p>

<h1 align="center">SD Card Multi-Copier</h1>

<p align="center">
  Free, open-source <b>SD card duplicator</b>: flash one image to many SD cards at the same time and verify every card with SHA-256.<br>
  For <b>Raspberry Pi</b> and embedded projects · <b>Windows 10/11</b> · <b>Linux</b>
</p>

---

## What is it?

**SD Card Multi-Copier** is a free tool to **flash multiple SD cards at once**. Plug several card readers into a USB hub, choose your `.img` file, and it writes the same OS image to all the cards in parallel, then verifies each one.

It's built for anyone preparing many cards: Raspberry Pi deployments, kiosks (e.g. FullPageOS), IoT devices, classrooms and production batches. Think of it as a **multi-card alternative to Balena Etcher or Raspberry Pi Imager**.

## Features

- **Bulk SD card flashing**: write to many cards in parallel
- **SHA-256 verification**: every card is read back and checked (catches bad or fake cards)
- Live **write / verify speed** and **time taken** for each card
- **Hot-plug**: insert or remove cards anytime
- **Safe**: the system disk is never shown, and erasing needs confirmation
- **Never hangs**: Stop works anytime, even on a frozen card
- Modern dark UI · single portable executable

## Download

Get the latest version from **[Releases](../../releases)**:

| OS | File |
|---|---|
| Windows 10 / 11 (64-bit) | `SDCopier-windows-x64.exe` |
| Linux x86-64 (Ubuntu 22.04+) | `SDCopier-linux-x64` |

## How to use

**Windows:** run the `.exe` and click **Yes** on the admin prompt.
If SmartScreen warns you, click **More info → Run anyway**.

**Linux:**
```bash
chmod +x SDCopier-linux-x64
sudo -E ./SDCopier-linux-x64
```

Then:
1. Click **Choose Image** and select your `.img` file
2. Insert the SD cards (they appear automatically)
3. Click **Start Copy** and confirm
4. Wait for **Done ✔** on each card

## Run from source

```bash
pip install "PySide6_Essentials==6.11.0"
sudo -E python sd.py        # Linux
python sd.py                # Windows (asks for admin)
```

> Use PySide6 **6.11.0**. Version 6.12.0 crashes on Python 3.10.

## Notes

- Extract `.zip` / `.xz` images before use
- Close Explorer windows showing the card before you copy (Windows)
- Test Boot (QEMU) is Linux-only and experimental
- Logs: `/var/log/sdcopier.log` (Linux), `C:\ProgramData\SDCopier\sdcopier.log` (Windows)

## Keywords

SD card duplicator · SD card cloner · flash multiple SD cards · bulk SD card writer · Raspberry Pi image flasher · multi SD card copier · Etcher alternative · Win32 Disk Imager alternative

---

⭐ If this tool saved you time, please **star the repo**. It helps others find it!
