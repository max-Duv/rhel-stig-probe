from __future__ import annotations

import platform
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple

from ..models import HostInfo

FALLBACK_PATH_DIRS = ("/usr/sbin", "/sbin", "/usr/bin", "/bin")


@dataclass
class ProbeContext:
    host: HostInfo
    allow_intrusive: bool = False

    @property
    def is_linux(self) -> bool:
        return platform.system().lower() == "linux"


def find_binary(name: str) -> Optional[str]:
    exe = shutil.which(name)
    if exe:
        return exe
    for d in FALLBACK_PATH_DIRS:
        cand = Path(d) / name
        if cand.is_file():
            return str(cand)
    return None


def run_cmd(args: list[str], timeout_sec: int = 10) -> Tuple[int, str, str]:
    exe = find_binary(args[0])
    if not exe:
        return 127, "", f"{args[0]} not found"
    try:
        p = subprocess.run([exe] + args[1:], capture_output=True, text=True, timeout=timeout_sec)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", f"{args[0]} timed out"
    except OSError as ex:
        return 126, "", str(ex)


def read_text(path: str) -> Optional[str]:
    p = Path(path)
    if not p.is_file():
        return None
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except PermissionError:
        return "__PERMISSION_DENIED__"
    except OSError:
        return None


def strip_inline_comment(val: str) -> str:
    return val.split("#", 1)[0].split(";", 1)[0].strip()
