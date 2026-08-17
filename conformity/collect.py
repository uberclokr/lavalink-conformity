"""Snapshot collection — turns live sources (UISP + routers) or a snapshot
file into one NetworkSnapshot dict that the audit pipeline consumes.

Snapshot shape:
    {"ts", "source", "routers": [RouterFacts], "uisp": {"devices", "links"},
     "crm": {"services"}}
"""
import datetime
import json
import os
import re

from .collectors import make_collector
from .crm import CrmClient
from .uisp import FileSource, UispClient

ROUTER_ROLES = {"router", "gateway"}


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def live_available(cfg: dict) -> bool:
    return bool(cfg["uisp"]["url"] and cfg["uisp"]["api_key"])


def collect_live(cfg: dict) -> dict:
    uisp = UispClient(cfg["uisp"]["url"], cfg["uisp"]["api_key"],
                      cfg["uisp"]["verify_ssl"], cfg["uisp"]["cache_ttl"])
    devices = uisp.devices()
    links = uisp.links()
    pattern = cfg["routers"].get("name_pattern", "")
    routers = []
    for d in devices:
        if (d.get("role") or "").lower() not in ROUTER_ROLES or not d.get("ip"):
            continue
        name = d.get("name") or ""
        if pattern and not re.search(pattern, name):
            continue
        routers.append(collect_router(cfg, d))
    services = []
    if cfg["crm"]["url"] and cfg["crm"]["app_key"]:
        try:
            services = CrmClient(cfg["crm"]["url"], cfg["crm"]["app_key"],
                                 cfg["crm"]["verify_ssl"]).services()
        except Exception:
            services = []
    return {"ts": _now(), "source": "live", "routers": routers,
            "uisp": {"devices": devices, "links": links},
            "crm": {"services": services}}


def save_snapshot(cfg: dict, snap: dict) -> None:
    """Persist a snapshot as the reusable one (survives app restarts)."""
    os.makedirs(cfg["data"]["dir"], exist_ok=True)
    out = dict(snap)
    out.pop("age_s", None)
    with open(os.path.join(cfg["data"]["dir"], "last_snapshot.json"), "w") as f:
        json.dump(out, f, indent=1)


def collect_router(cfg: dict, device: dict) -> dict:
    """Collect one router's facts from its UISP device record. Used by the
    full sweep and by per-router retry."""
    d = dict(device)
    name = (d.get("name") or "").upper()
    if name.startswith("CR"):
        d["conformity_role"] = "core"
    elif name.startswith("DR"):
        d["conformity_role"] = "distribution"
    return make_collector(d, cfg["routers"]).collect()


def collect_file(path: str) -> dict:
    snap = FileSource(path).snapshot()
    snap.setdefault("ts", _now())
    snap.setdefault("source", "file")
    return snap


def snapshot_age_s(snap: dict) -> float | None:
    try:
        ts = datetime.datetime.strptime(
            snap["ts"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc)
    except (KeyError, TypeError, ValueError):
        return None
    return (datetime.datetime.now(datetime.timezone.utc) - ts).total_seconds()


def get_snapshot(cfg: dict, refresh: bool = False) -> dict:
    """Resolve per data.source: live when configured, else snapshot file.

    Live snapshots persist in data/last_snapshot.json and are reused until
    max_snapshot_age_s, so restarting the app doesn't re-scan the routers;
    refresh=True (the Run audit button) always collects fresh. In auto mode
    a live failure falls back to a snapshot file (annotated) instead of
    erroring the whole app."""
    mode = cfg["data"]["source"]
    if mode == "uisp" or (mode == "auto" and live_available(cfg)):
        cached_path = os.path.join(cfg["data"]["dir"], "last_snapshot.json")
        if not refresh and os.path.exists(cached_path):
            try:
                snap = collect_file(cached_path)
            except (OSError, ValueError):
                snap = None
            if snap is not None:
                age = snapshot_age_s(snap)
                if age is not None and age < cfg["data"]["max_snapshot_age_s"]:
                    snap["age_s"] = int(age)
                    return snap
        try:
            snap = collect_live(cfg)
        except Exception as e:
            if mode != "auto":
                raise
            # A stale real snapshot beats the bundled demo file.
            fallback = cached_path if os.path.exists(cached_path) \
                else cfg["data"]["snapshot_file"]
            snap = collect_file(fallback)
            snap["live_error"] = str(e)
            return snap
        save_snapshot(cfg, snap)
        return snap
    return collect_file(cfg["data"]["snapshot_file"])
