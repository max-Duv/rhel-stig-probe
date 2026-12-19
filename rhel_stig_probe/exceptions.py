from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Dict, Optional

from .models import ExceptionEntry


def load_exceptions(path: Optional[str], today: Optional[dt.date] = None) -> Dict[str, ExceptionEntry]:
    if not path:
        return {}
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Exceptions file not found: {path}")

    raw = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        entries = raw.get("exceptions")
        if entries is None:
            entries = []
    elif isinstance(raw, list):
        entries = raw
    else:
        raise ValueError(f"Exceptions file must contain a JSON object or list: {path}")

    if not isinstance(entries, list):
        raise ValueError(f"'exceptions' field must be a list in {path}")

    ref_day = today or dt.date.today()
    out: Dict[str, ExceptionEntry] = {}

    for idx, item in enumerate(entries):
        if not isinstance(item, dict):
            raise ValueError(f"Exception entry at index {idx} must be a JSON object")
        rid = str(item.get("rule_id") or "").strip()
        if not rid:
            continue

        raw_exp = item.get("expires")
        exp_str = raw_exp.strip() if isinstance(raw_exp, str) else ""
        # Fail closed: missing, non-string, or unparseable expiration dates are treated as expired.
        expired = True
        if exp_str:
            try:
                if len(exp_str) == 10:
                    exp_date = dt.date.fromisoformat(exp_str)
                    expired = exp_date < ref_day
                else:
                    expired = True
            except ValueError:
                expired = True

        out[rid] = ExceptionEntry(
            rule_id=rid,
            reason=str(item.get("reason") or "Approved exception"),
            approver=str(item.get("approver") or "ISSM"),
            expires=exp_str or "<missing>",
            expired=expired,
        )
    return out
