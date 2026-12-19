from __future__ import annotations

import os
import platform
import re
import socket
from pathlib import Path
from typing import Dict

from .models import HostInfo


def parse_os_release(text: str) -> Dict[str, str]:
    data: Dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        val = v.strip()
        # Strip matching outer quotes only; strip inline comments if unquoted.
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        else:
            val = val.split("#", 1)[0].strip()
        data[k.strip()] = val
    return data


def read_boot_id(path: str = "/proc/sys/kernel/random/boot_id") -> str:
    p = Path(path)
    if p.is_file():
        try:
            return p.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return ""
    return ""


def detect_host(os_release_path: str = "/etc/os-release") -> HostInfo:
    data: Dict[str, str] = {}
    p = Path(os_release_path)
    if p.is_file():
        try:
            data = parse_os_release(p.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            data = {}

    os_id = data.get("ID", platform.system()).strip().lower()
    os_version = data.get("VERSION_ID", platform.release())
    pretty = data.get("PRETTY_NAME", f"{platform.system()} {platform.release()}")

    major = None
    m = re.match(r"^(\d+)", str(os_version))
    if m and os_id in ("rhel", "centos", "rocky", "almalinux", "ol"):
        major = int(m.group(1))

    is_root = False
    if hasattr(os, "geteuid"):
        is_root = os.geteuid() == 0

    return HostInfo(
        hostname=socket.gethostname(),
        os_id=os_id,
        os_version=os_version,
        major_version=major,
        pretty_name=pretty,
        is_root=is_root,
        platform=platform.system(),
    )
