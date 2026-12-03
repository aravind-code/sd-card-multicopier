# sd-card-multicopier
Flash one OS image to many SD cards in parallel and verify each with SHA-256. Windows + Linux, modern UI.
<p align="center">
  <img src="sdcopier.png" width="110" alt="icon">
</p>

<h1 align="center">SD Card Multi-Copier</h1>

<p align="center">
  Flash one image to many SD cards at once, and verify every card with SHA-256.<br>
  <b>Windows 10/11</b> · <b>Linux</b>
</p>

---

## Features

- Writes to multiple SD cards in parallel
- Verifies every card with SHA-256 (catches bad or fake cards)
- Shows live write / verify speed, plus the time taken for each card
- Hot-plug: insert or remove cards anytime
- The system disk is never shown, and erasing needs confirmation
- Stop works anytime, and the app never hangs
- Modern dark UI

## Download

Get the latest version from **[Releases](../../releases)**:

| OS | File |
|---|---|
| Windows | `SDCopier-windows-x64.exe` |
| Linux | `SDCopier-linux-x64` |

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
