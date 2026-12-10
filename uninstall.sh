#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PURGE=false
if [[ "${1:-}" == "--purge" ]]; then
  PURGE=true
fi

OS="$(uname -s)"

if [[ "${OS}" == "Linux" ]]; then
  echo "==> Stopping and disabling retype.service"
  systemctl --user disable --now retype.service 2>/dev/null || true
  rm -f "${HOME}/.config/systemd/user/retype.service"
  systemctl --user daemon-reload 2>/dev/null || true

  UDEV_RULE="/etc/udev/rules.d/70-retype.rules"
  if [[ -f "${UDEV_RULE}" ]]; then
    echo "==> Removing udev rule (${UDEV_RULE})"
    sudo rm -f "${UDEV_RULE}"
    sudo udevadm control --reload-rules
    sudo udevadm trigger --subsystem-match=input --action=change
    sudo udevadm trigger --subsystem-match=misc --sysname-match=uinput --action=change
  fi
fi

echo "==> Removing CLI wrapper and runtime socket"
for candidate in /opt/homebrew/bin/retype /usr/local/bin/retype; do
  if [[ -L "${candidate}" && "$(readlink "${candidate}")" == "${HOME}/.local/bin/retype" ]]; then
    rm -f "${candidate}"
  fi
done
rm -f "${HOME}/.local/bin/retype"
rm -f "${XDG_RUNTIME_DIR:-/tmp/retype-$(id -u)}/retype.sock"

if [[ "${PURGE}" == true ]]; then
  echo "==> Purging config and local venv"
  rm -rf "${HOME}/.config/retype" "${PROJECT_DIR}/.runtime-venv"
  echo "retype completely removed. Delete ${PROJECT_DIR} to remove the source files."
else
  echo "retype uninstalled. (Run ./uninstall.sh --purge to also delete ~/.config/retype and .runtime-venv.)"
fi
