# Install, Upgrade, Repair, and Uninstall

This guide covers the native all-users Windows installer, `9NS-Setup-1.2.2.exe`. Its wizard and command-line options are separate from the optional Inno Setup script.

## Requirements

- Windows 10 or 11, 64-bit x64.
- Administrator rights. The installer requests elevation.
- The optional kernel DNS guard must meet Windows driver-signing requirements. Do not enable test signing on a machine unless you understand and accept the security implications.

The installer checks Windows/x64 compatibility, the inbox `tar.exe`, destination and permissions, available disk space, and running 9NS processes and services.

## Install

1. Run `9NS-Setup-1.2.2.exe` and review the license.
2. Choose **Typical** for the current defaults or **Custom** to select the destination and components.
3. Review the choices and allow setup to finish. The app launches only when you select **Finish** with launch enabled.

Fresh installations select desktop and Start Menu shortcuts by default. The background service and kernel DNS guard are not selected by default. Installing the driver requires a compatible signed driver or an appropriately configured test machine.

### Upgrade an existing installation

Before upgrading, exit 9NS from its tray menu and stop its background service normally so it can restore adapter DNS. If reinstalling the kernel driver, stop `NineNsFlt` first. A normal installation does not terminate running application or service processes.

Registered installations are upgraded in place. Settings and DNS backups in `%ProgramData%\9NS` are preserved, as is a root-level `config.json` in the installation folder. Unchecked integrations are left installed rather than removed. Existing service account, startup, and recovery settings are preserved when the service executable path is updated. A newly registered service starts on the next Windows boot.

### Setup failures and recovery

Setup records planned file ownership before replacing payload files. If installation fails, the recorded recovery manifest can be used to retry even if `9ns.exe` was not copied yet. Unknown files are preserved; the installer will not overwrite a new unowned file.

There is **no automatic rollback**. Some files may already have been updated when setup fails. Resolve the reported issue and rerun setup; do not delete the recovery manifest. If a newly created service fails to install, setup requests rollback and reports whether deletion was requested or the final state is unknown. Windows may defer physical removal until the service stops and its handles close.

Setup does not start the background service, reboot Windows, enable test signing, or disable Secure Boot.

## Unattended installation and command-line options

Run unattended installation from an elevated PowerShell session. `/silent` requires `/acceptlicense` for installation, does not bypass UAC, and never launches the app even if `/launch=yes` is supplied.

```powershell
$setup = Start-Process -FilePath .\9NS-Setup-1.2.2.exe -ArgumentList @(
    '/silent', '/acceptlicense', '/service=yes', '/driver=no',
    '/desktop=no', '/startmenu=yes'
) -Wait -PassThru
$setup.ExitCode
```

Supported switches are case-insensitive and cannot be repeated:

| Switch | Meaning / default |
| --- | --- |
| `/silent` | Run without setup UI. Installation also requires `/acceptlicense`. |
| `/uninstall` | Remove the registered native installation. |
| `/repair` | Repair the registered native installation by re-extracting its payload. |
| `/keepdata=yes\|no` | Uninstall data choice; defaults to `yes` (keep data). |
| `/acceptlicense` | Accept the bundled AGPL v3 license. |
| `/dir=<absolute folder>` | Existing registered folder, or `Program Files\9NS` for a new installation. |
| `/log=<absolute file>` | Write a new UTF-8 log file. Its parent directory must already exist; an existing file is not overwritten. |
| `/desktop=yes|no` | Desktop shortcut; defaults to `yes`. |
| `/startmenu=yes|no` | Start Menu shortcut; defaults to `yes`. |
| `/service=yes|no` | Register the background service; defaults to `no`. |
| `/driver=yes|no` | Install the kernel DNS guard; defaults to `no`. |
| `/launch=yes|no` | Launch when setup finishes; defaults to `yes`, but is always disabled in silent mode. |
| `/help` or `/?` | Show options. `/silent /help` prints help without a dialog. |

Quote an entire argument containing spaces, for example `"/dir=C:\Program Files\9NS"`.

By default, setup writes a uniquely named `%TEMP%\9NS-Setup-<random>.log` with installation stages, pre-install failures, and integration warnings. The completion screen and console output identify its path.

Installer exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Success. |
| `1` | Installation or log failure. |
| `2` | Invalid command line. |
| `3` | Pre-install check failed. |
| `4` | Core files installed with integration or log warnings. Check the log; this code does not confirm service or driver installation. |
| `1602` | Cancelled. |

`/uninstall` and `/repair` cannot be combined. Installation component switches are not accepted with `/uninstall`; `/dir` cannot point to a different folder from the registered installation. Silent uninstall does not require `/acceptlicense`.

## Uninstall

Use Windows **Installed apps** (or **Add or remove programs**) → **9NS** → **Uninstall**, or run `uninstall.exe /uninstall` from the registered installation folder. The native uninstaller requests administrator rights. Keeping settings, logs, and DNS backup data is the default.

The uninstaller requires the registered installation and a valid ownership manifest. A missing or unreadable manifest is a preflight failure; it is never treated as permission to recursively delete the installation folder.

Example silent removal that purges the supported runtime data:

```powershell
$remove = Start-Process -FilePath '.\uninstall.exe' -ArgumentList @(
    '/uninstall', '/silent', '/keepdata=no', '/log=C:\temp\9ns-uninstall.log'
) -Wait -PassThru
$remove.ExitCode
```

The log’s parent directory must already exist and the log file must not exist. A quiet Windows uninstall command keeps data by default.

Teardown stops the installed GUI, stops and deletes its service, waits for its watchdog, and runs `9ns.exe --restore-dns` before removing application files. It then handles the driver service and identified driver package, shared shortcuts, the current user’s `HKCU\Software\9NS`, and manifest-owned files and empty directories. The ARP entry is removed only after file removal succeeds. The running `uninstall.exe` may need deletion at reboot; the completion report and log indicate this.

Unknown files and a root-level `config.json` in the installation folder are always preserved. `/keepdata=no` removes only `config.json`, `system-dns-backup.json`, `service.log`, `9ns.log`, and recognized log rotations inside the protected runtime directory. A nonempty directory is kept. No portable copy outside the registered folder is intentionally stopped.

DNS-restore and driver-removal failures are reported as warnings. Review the log before assuming adapter DNS and driver state are clean. A failed file removal retains the ARP entry for retry.

Uninstaller exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Success. |
| `1` | Fatal operation or log failure. |
| `2` | Invalid arguments. |
| `3` | Preflight failure. |
| `4` | Warnings; review the log and completion report. |
| `1602` | Cancelled. |

`uninstall.bat` is an emergency fallback only if `uninstall.exe` is missing. It is **not equivalent** to the native uninstaller: it does not restore adapter DNS and does not provide the same cleanup or logging guarantees. Run it elevated, and restore DNS first with `9ns.exe --restore-dns` while that executable is still available. Service command-line operations also accept `--quiet` to suppress modal dialogs.

## Repair

Run `uninstall.exe /repair` or `uninstall.exe /repair /silent` from the registered installation. Repair stops installed processes, restores adapter DNS, and re-extracts the bundled application payload. The recovery manifest and uninstaller are committed before payload replacement.

Repair leaves `%ProgramData%\9NS` settings and unknown files untouched. It is not a factory reset or an upgrade to a newer version. Component switches such as `/service=yes` and `/driver=yes` re-register the selected integrations; unchecked integrations are not removed. The setup log and exit-code contract apply. Repair is a command-line mode, not an advertised non-MSI Windows Repair button.

## Build the native installer

From an MSYS2 UCRT64 shell, build the portable package first, then run:

```bash
python scripts/package_windows.py
python scripts/create_setup.py
```

The setup generator reuses an existing portable ZIP, so rebuild that ZIP after application changes. These wizard and command-line options apply to the native installer, not the separate optional Inno Setup script.
