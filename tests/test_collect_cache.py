import datetime
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from conformity import collect  # noqa: E402
from conformity.config import DEFAULTS  # noqa: E402
import copy  # noqa: E402


def _cfg(tmp_path):
    cfg = copy.deepcopy(DEFAULTS)
    cfg["uisp"]["url"] = "https://uisp.invalid"
    cfg["uisp"]["api_key"] = "x"
    cfg["data"]["dir"] = str(tmp_path)
    cfg["data"]["snapshot_file"] = str(tmp_path / "demo.json")
    return cfg


def _write_snap(tmp_path, name, age_s):
    ts = (datetime.datetime.now(datetime.timezone.utc)
          - datetime.timedelta(seconds=age_s)).strftime("%Y-%m-%dT%H:%M:%SZ")
    snap = {"ts": ts, "source": "live", "routers": [],
            "uisp": {"devices": [], "links": []}, "crm": {"services": []}}
    with open(tmp_path / name, "w") as f:
        json.dump(snap, f)
    return snap


def test_recent_snapshot_reused_without_scanning(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    _write_snap(tmp_path, "last_snapshot.json", age_s=120)
    monkeypatch.setattr(collect, "collect_live",
                        lambda c: pytest.fail("should not re-scan"))
    snap = collect.get_snapshot(cfg)
    assert snap["source"] == "live"
    assert 100 <= snap["age_s"] <= 200


def test_stale_snapshot_triggers_recollect(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    _write_snap(tmp_path, "last_snapshot.json", age_s=7200)
    fresh = {"ts": "x", "source": "live", "routers": [],
             "uisp": {"devices": [], "links": []}, "crm": {"services": []}}
    monkeypatch.setattr(collect, "collect_live", lambda c: fresh)
    assert collect.get_snapshot(cfg) is fresh


def test_refresh_bypasses_cached_snapshot(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    _write_snap(tmp_path, "last_snapshot.json", age_s=10)
    called = []
    fresh = {"ts": "x", "source": "live", "routers": [],
             "uisp": {"devices": [], "links": []}, "crm": {"services": []}}
    monkeypatch.setattr(collect, "collect_live",
                        lambda c: called.append(1) or fresh)
    assert collect.get_snapshot(cfg, refresh=True) is fresh
    assert called


def test_live_failure_falls_back_to_stale_snapshot(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    _write_snap(tmp_path, "last_snapshot.json", age_s=7200)

    def boom(c):
        raise RuntimeError("uisp down")
    monkeypatch.setattr(collect, "collect_live", boom)
    snap = collect.get_snapshot(cfg)
    assert snap["live_error"] == "uisp down"
    assert snap["source"] == "live"  # the stale real snapshot, not the demo
