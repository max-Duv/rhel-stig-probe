from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tarfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def create_evidence_bundle(
    files: List[Path],
    bundle_path: str,
    metadata: Optional[Dict[str, Any]] = None,
    gpg_key: Optional[str] = None,
) -> Tuple[str, Optional[str]]:
    """Creates a tamper-evident .tar.gz with MANIFEST.sha256 and optional detached GPG signature."""
    manifest_lines: List[str] = []
    existing = [p for p in files if p.is_file()]
    for p in sorted(existing, key=lambda x: x.name):
        manifest_lines.append(f"{sha256_file(p)}  {p.name}")

    out_p = Path(bundle_path)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    meta_bytes = json.dumps(metadata or {}, indent=2).encode("utf-8")
    manifest_bytes = ("\n".join(manifest_lines) + "\n").encode("utf-8")

    import io
    with tarfile.open(out_p, "w:gz") as tf:
        for p in sorted(existing, key=lambda x: x.name):
            tf.add(p, arcname=p.name)
        for name, data in (("MANIFEST.sha256", manifest_bytes), ("bundle_meta.json", meta_bytes)):
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))

    sig_path: Optional[str] = None
    if gpg_key and shutil.which("gpg"):
        asc = str(out_p) + ".asc"
        proc = subprocess.run(
            ["gpg", "--batch", "--yes", "--armor", "--detach-sign", "--local-user", gpg_key, "-o", asc, str(out_p)],
            capture_output=True, text=True, timeout=60,
        )
        if proc.returncode == 0 and Path(asc).is_file():
            sig_path = asc
    return str(out_p), sig_path


def verify_evidence_bundle(bundle_path: str) -> Tuple[bool, List[str]]:
    """Verifies every member listed in MANIFEST.sha256 inside the evidence bundle."""
    errors: List[str] = []
    with tarfile.open(bundle_path, "r:gz") as tf:
        members = {m.name: m for m in tf.getmembers() if m.isfile()}
        if "MANIFEST.sha256" not in members:
            return False, ["MANIFEST.sha256 missing from bundle"]
        manifest_txt = tf.extractfile(members["MANIFEST.sha256"]).read().decode("utf-8")  # type: ignore[union-attr]
        for ln in manifest_txt.splitlines():
            s = ln.strip()
            if not s:
                continue
            parts = s.split(None, 1)
            if len(parts) != 2:
                errors.append(f"Malformed manifest line: {s}")
                continue
            expected_hash, name = parts
            if name not in members:
                errors.append(f"Missing file: {name}")
                continue
            data = tf.extractfile(members[name]).read()  # type: ignore[union-attr]
            actual = hashlib.sha256(data).hexdigest()
            if actual != expected_hash:
                errors.append(f"SHA-256 mismatch: {name}")
    return len(errors) == 0, errors
