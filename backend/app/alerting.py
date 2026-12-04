"""Alerting settings that admins change in Settings → Alerting. Each one starts from its .env value; a value saved here takes
precedence until it is reset (saved empty). Kept in one AppSetting row and cached for 10 seconds, so the API and the worker pick up
a change within seconds without a restart.

Security alert kinds, their channels and their limits live in Security → Alerts (secalerts.py); channels in Alert channels."""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone

from .config import get_settings

KEY = "alerting"
# name -> (group, label, help, type, min, max)
FIELDS: dict[str, tuple[str, str, str, str, float | None, float | None]] = {
    "alert_after_failures": ("When to alert", "Failed checks in a row before an alert", "1 = alert at the first failed check. Each server and service can override it.", "int", 1, 50),
    "reminder_minutes": ("When to alert", "Repeat the alert every (minutes)", "While something stays down or over a limit. 0 = never repeat. Each monitor can override it.", "int", 0, 10080),
    "alert_retry_minutes": ("When to alert", "Keep retrying an undelivered alert for (minutes)", "After this an alert that could not be delivered is given up: a very late message is only noise.", "int", 5, 1440),
    "cpu_threshold": ("Default limits for new servers", "CPU (%)", "Used when a server is added without its own limit.", "float", 1, 100),
    "memory_threshold": ("Default limits for new servers", "Memory (%)", "", "float", 1, 100),
    "disk_threshold": ("Default limits for new servers", "Disk (%)", "", "float", 1, 100),
    "load_threshold": ("Default limits for new servers", "Load average (1 min)", "", "float", 0, 1000),
    "swap_threshold": ("Default limits for new servers", "Swap (%)", "", "float", 1, 100),
    "process_threshold": ("Default limits for new servers", "One process's CPU (% of one core)", "100 = one full core.", "float", 1, 100000),
    "cert_alert_days": ("Certificates and domains", "Warn this many days before expiry", "Comma-separated, e.g. 30,14,7. Each service can override it.", "days", None, None),
    "cert_check_hours": ("Certificates and domains", "Re-read certificates every (hours)", "", "int", 1, 168),
    "k8s_offline_seconds": ("Kubernetes", "A cluster agent counts as offline after (seconds)", "", "int", 30, 3600),
    "ssh_new_source_alerts": ("Security", "Alert on an SSH login from a new address", "The first login on a server from an address never seen there.", "bool", None, None),
    "zt_known_address_days": ("Security", "SM-Watch sign-in from an address not used for (days)", "Alerts when someone signs in from an address they have not used for this long.", "int", 1, 3650),
    "zt_failed_signin_alert": ("Security", "Failed SM-Watch sign-ins in 10 minutes before an alert", "0 = never.", "int", 0, 1000),
    "zt_token_max_days": ("Security", "Agent tokens older than (days) need rotating", "A server with an older token is not counted as verified on the Zero trust page.", "int", 1, 3650),
    "usage_warn_percent": ("Dashboard", "Usage bars turn amber at (%)", "", "float", 1, 100),
    "usage_bad_percent": ("Dashboard", "Usage bars turn red at (%)", "", "float", 1, 100),
}
_cache: dict = {"at": 0.0, "value": None}
_lock = threading.Lock()


def _saved() -> dict:
    with _lock:
        if _cache["value"] is not None and time.monotonic() - _cache["at"] < 10:
            return _cache["value"]
    from .database import SessionLocal
    from .models import AppSetting
    value: dict = {}
    try:
        with SessionLocal() as db:
            row = db.get(AppSetting, KEY)
            value = json.loads(row.value) if row and row.value else {}
    except Exception:            # no table yet (first start) or a broken row: the .env values apply
        value = {}
    with _lock:
        _cache.update(at=time.monotonic(), value=value)
    return value


def forget() -> None:
    with _lock:
        _cache.update(at=0.0, value=None)


def value(name: str):
    """The effective value: saved by an admin, else the .env value."""
    saved = (_saved().get("values") or {})
    return saved[name] if name in saved else getattr(get_settings(), name)


def view() -> dict:
    s = get_settings()
    saved = _saved()
    vals = saved.get("values") or {}
    return {"fields": [{"name": n, "group": g, "label": l, "help": h, "type": t, "min": mn, "max": mx, "default": getattr(s, n),
                        "value": vals.get(n, getattr(s, n)), "overridden": n in vals} for n, (g, l, h, t, mn, mx) in FIELDS.items()],
            "updated_by": saved.get("updated_by"), "updated_at": saved.get("updated_at")}


def parse(name: str, raw):
    """Validates one submitted value; None means "back to the .env value". Raises ValueError with a readable message."""
    if raw is None or raw == "":
        return None
    group, label, _, kind, mn, mx = FIELDS[name]
    if kind == "bool":
        if not isinstance(raw, bool):
            raise ValueError(f"{label}: on or off")
        return raw
    if kind == "days":
        days = sorted({int(d) for d in str(raw).replace(" ", "").split(",") if d.isdigit() and 0 < int(d) <= 365}, reverse=True)
        if not days:
            raise ValueError(f"{label}: give days between 1 and 365, e.g. 30,14,7")
        return ",".join(str(d) for d in days)
    try:
        v = int(raw) if kind == "int" else float(raw)
    except (TypeError, ValueError):
        raise ValueError(f"{label}: a number") from None
    if (mn is not None and v < mn) or (mx is not None and v > mx):
        raise ValueError(f"{label}: between {mn:g} and {mx:g}")
    return v


def save(db, values: dict, user: str) -> list[str]:
    """Stores the values that differ from .env; returns readable changes for the audit log."""
    from .models import AppSetting
    s = get_settings()
    unknown = [k for k in values if k not in FIELDS]
    if unknown:
        raise ValueError(f"Unknown setting '{unknown[0]}'")
    before = (_saved().get("values") or {}).copy()
    after = dict(before)
    for name, raw in values.items():
        v = parse(name, raw)
        if v is None or v == getattr(s, name):
            after.pop(name, None)
        else:
            after[name] = v
    if "usage_warn_percent" in after or "usage_bad_percent" in after:
        warn = after.get("usage_warn_percent", s.usage_warn_percent)
        bad = after.get("usage_bad_percent", s.usage_bad_percent)
        if warn >= bad:
            raise ValueError("Usage bars: amber must start below red")
    changes = [f"{FIELDS[n][1]}: {before.get(n, getattr(s, n))} -> {after.get(n, getattr(s, n))}" for n in FIELDS if before.get(n, getattr(s, n)) != after.get(n, getattr(s, n))]
    row = db.get(AppSetting, KEY) or AppSetting(key=KEY)
    row.value = json.dumps({"values": after, "updated_by": user, "updated_at": datetime.now(timezone.utc).isoformat()})
    db.add(row)
    db.flush()
    forget()
    return changes
