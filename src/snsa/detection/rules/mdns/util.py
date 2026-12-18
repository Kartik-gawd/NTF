"""Small numeric/time helpers shared by the mDNS package."""

import math
from datetime import datetime, timedelta, timezone
from typing import Any, Dict


def clip(x: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if x < lo else hi if x > hi else x


def log_saturate(x: float, cap: float) -> float:
    """Plan s3.1 logarithmic saturation: clip(ln(1+x)/ln(1+cap))."""
    if x <= 0 or cap <= 0:
        return 0.0
    return clip(math.log1p(x) / math.log1p(cap))


def linear_scale(x: float, lo: float, hi: float) -> float:
    """Plan s3.1 linear capped scaling."""
    if hi <= lo:
        return 0.0
    return clip((x - lo) / (hi - lo))


def deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def to_epoch(ts: Any) -> float:
    """Event timestamp -> epoch seconds.

    Parsers in this repo create naive *local* datetimes
    (``datetime.fromtimestamp``), so ``.timestamp()`` is the exact inverse.
    """
    if isinstance(ts, datetime):
        return ts.timestamp()
    return float(ts)


def shift_ts(ts: Any, seconds: float) -> Any:
    """Shift an event timestamp by ``seconds`` preserving its type."""
    if isinstance(ts, datetime):
        return ts + timedelta(seconds=seconds)
    return float(ts) + seconds


def utcnow() -> datetime:
    """Naive UTC now (same value as the deprecated ``datetime.utcnow()``)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    data = s.encode("utf-8", "replace")
    n = len(data)
    counts: Dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    return -sum((c / n) * math.log2(c / n) for c in counts.values())
