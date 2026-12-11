"""Cross-platform Start-at-Login management (zero external dependencies).

- macOS: ~/Library/LaunchAgents/me.uriv.retype.plist
- Windows: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run (value "Retype")
- Linux: systemd user service (retype.service) when installed, else ~/.config/autostart/retype.desktop
"""

from __future__ import annotations

import logging
import os
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

from .paths import is_frozen

log = logging.getLogger("retype.autostart")

MAC_LAUNCH_AGENT_LABEL = "me.uriv.retype"
WIN_RUN_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
WIN_RUN_VALUE = "Retype"
LINUX_SYSTEMD_UNIT = "retype.service"


def _launch_command(platform: Optional[str] = None) -> List[str]:
    """Return the argv used to start Retype at login."""
    plat = platform or sys.platform
    exe = os.path.abspath(sys.executable)
    if is_frozen():
        return [exe]
    if plat == "win32":
        pyw = Path(exe).with_name("pythonw.exe")
        if pyw.is_file():
            return [str(pyw), "-m", "retype.app"]
    return [exe, "-m", "retype", "run"]


def mac_launch_agent_path(home: Optional[Path] = None) -> Path:
    base = home or Path.home()
    return base / "Library" / "LaunchAgents" / f"{MAC_LAUNCH_AGENT_LABEL}.plist"


def linux_autostart_desktop_path(config_home: Optional[Path] = None) -> Path:
    if config_home is not None:
        base = config_home
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"))
    return base / "autostart" / "retype.desktop"


def _has_linux_systemd_unit(home: Optional[Path] = None) -> bool:
    if shutil.which("systemctl") is None:
        return False
    base = home or Path.home()
    candidates = [
        Path("/usr/lib/systemd/user") / LINUX_SYSTEMD_UNIT,
        Path("/lib/systemd/user") / LINUX_SYSTEMD_UNIT,
        Path("/etc/systemd/user") / LINUX_SYSTEMD_UNIT,
        base / ".config" / "systemd" / "user" / LINUX_SYSTEMD_UNIT,
    ]
    return any(p.is_file() for p in candidates)


def is_autostart_supported(platform: Optional[str] = None) -> bool:
    plat = platform or sys.platform
    if plat == "darwin":
        # Avoid writing a LaunchAgent pointing into a transient mounted DMG volume.
        if is_frozen():
            exe_raw = str(sys.executable)
            if exe_raw.startswith("/Volumes/") or os.path.abspath(exe_raw).startswith("/Volumes/"):
                return False
        return True
    if plat == "win32":
        return True
    if plat.startswith("linux"):
        return True
    return False


def is_autostart_enabled(platform: Optional[str] = None) -> bool:
    plat = platform or sys.platform
    try:
        if plat == "darwin":
            return mac_launch_agent_path().is_file()
        if plat == "win32":
            import winreg  # type: ignore[import-not-found]

            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, WIN_RUN_SUBKEY, 0, winreg.KEY_READ) as key:
                    val, _ = winreg.QueryValueEx(key, WIN_RUN_VALUE)
                    return bool(val)
            except FileNotFoundError:
                return False
        if plat.startswith("linux"):
            if _has_linux_systemd_unit():
                res = subprocess.run(
                    ["systemctl", "--user", "is-enabled", LINUX_SYSTEMD_UNIT],
                    capture_output=True,
                    text=True,
                )
                return res.returncode == 0
            return linux_autostart_desktop_path().is_file()
    except Exception as exc:
        log.debug("Failed to inspect autostart state: %s", exc)
    return False


def set_autostart(enabled: bool, platform: Optional[str] = None) -> bool:
    """Enable or disable Start-at-Login. Returns True on success."""
    plat = platform or sys.platform
    if not is_autostart_supported(plat):
        return False

    try:
        if plat == "darwin":
            plist_path = mac_launch_agent_path()
            if enabled:
                plist_path.parent.mkdir(parents=True, exist_ok=True)
                payload = {
                    "Label": MAC_LAUNCH_AGENT_LABEL,
                    "ProgramArguments": _launch_command(plat),
                    "RunAtLoad": True,
                    "KeepAlive": False,
                    "ProcessType": "Interactive",
                }
                with plist_path.open("wb") as fh:
                    plistlib.dump(payload, fh)
            else:
                if plist_path.exists():
                    plist_path.unlink()
            return True

        if plat == "win32":
            import winreg  # type: ignore[import-not-found]

            with winreg.CreateKeyEx(
                winreg.HKEY_CURRENT_USER,
                WIN_RUN_SUBKEY,
                0,
                winreg.KEY_SET_VALUE,
            ) as key:
                if enabled:
                    cmd = _launch_command(plat)
                    quoted = " ".join(f'"{part}"' if " " in part else part for part in cmd)
                    winreg.SetValueEx(key, WIN_RUN_VALUE, 0, winreg.REG_SZ, quoted)
                else:
                    try:
                        winreg.DeleteValue(key, WIN_RUN_VALUE)
                    except FileNotFoundError:
                        pass
            return True

        if plat.startswith("linux"):
            if _has_linux_systemd_unit():
                action = "enable" if enabled else "disable"
                res = subprocess.run(
                    ["systemctl", "--user", action, LINUX_SYSTEMD_UNIT],
                    capture_output=True,
                    text=True,
                )
                return res.returncode == 0

            desktop_path = linux_autostart_desktop_path()
            if enabled:
                desktop_path.parent.mkdir(parents=True, exist_ok=True)
                cmd = " ".join(f'"{part}"' if " " in part else part for part in _launch_command(plat))
                desktop_path.write_text(
                    "[Desktop Entry]\n"
                    "Type=Application\n"
                    "Name=Retype\n"
                    "Comment=Automatic Hebrew/English keyboard layout switcher\n"
                    f"Exec={cmd}\n"
                    "Icon=retype\n"
                    "Terminal=false\n"
                    "X-GNOME-Autostart-enabled=true\n",
                    encoding="utf-8",
                )
            else:
                if desktop_path.exists():
                    desktop_path.unlink()
            return True
    except Exception as exc:
        log.warning("Failed to update autostart (%s): %s", enabled, exc)
        return False

    return False
