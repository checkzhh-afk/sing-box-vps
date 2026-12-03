"""Build the single-file installer for GitHub Releases."""

import hashlib
from pathlib import Path


ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
BOOTSTRAP = r'''#!/usr/bin/env bash
set -euo pipefail

if ! command -v python3 >/dev/null 2>&1; then
  if [[ ${1:-install} != install || $EUID != 0 ]] || ! command -v apt-get >/dev/null 2>&1; then
    printf '%s\n' '请在 Debian 或 Ubuntu 上以 root 运行安装命令。' >&2
    exit 1
  fi
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3
fi

IFS= read -r -d '' program <<'SING_BOX_VPS_PYTHON' || true
'''
END = '''SING_BOX_VPS_PYTHON
exec python3 -c "$program" "$0" "$@"
'''


if __name__ == "__main__":
    DIST.mkdir(exist_ok=True)
    installer = DIST / "sing-box-vps.sh"
    manager = (ROOT / "manager.py").read_text(encoding="utf-8").replace(
        "from firewall import FirewallError, sync_host_firewall\n", "")
    firewall = (ROOT / "firewall.py").read_text(encoding="utf-8")
    installer.write_bytes((BOOTSTRAP + firewall + "\n\n" + manager + END).encode())
    checksum = hashlib.sha256(installer.read_bytes()).hexdigest()
    (DIST / "SHA256SUMS").write_bytes(f"{checksum}  {installer.name}\n".encode())
