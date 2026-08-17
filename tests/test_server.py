import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from conformity.server import create_app  # noqa: E402


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    subprocess.run([sys.executable, os.path.join(ROOT, "tools", "make_demo_data.py")],
                   check=True, capture_output=True)
    os.chdir(ROOT)
    # pin the demo snapshot + registry so tests never touch a live UISP or
    # the machine's real config/prefixes.yaml
    cfg = tmp_path_factory.mktemp("cfg") / "config.yaml"
    cfg.write_text("data:\n  source: file\n"
                   "registry:\n  file: data/demo_prefixes.yaml\n")
    app = create_app(str(cfg))
    app.testing = True
    return app.test_client()


def test_status(client):
    r = client.get("/api/status")
    assert r.status_code == 200
    assert r.get_json()["app"] == "lavalink-conformity"


def test_audit_endpoint(client):
    r = client.get("/api/audit")
    assert r.status_code == 200
    body = r.get_json()
    assert body["stats"]["findings"] == 8
    assert body["topology"]["nodes"]


def test_index_served(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"Lavalink Conformity" in r.data


def test_acks_roundtrip(client):
    fid = client.get("/api/audit").get_json()["findings"][0]["id"]
    r = client.post("/api/acks", json={"id": fid, "note": "known"})
    assert fid in r.get_json()
    r = client.post("/api/acks", json={"id": fid, "ack": False})
    assert fid not in r.get_json()


def test_registry_draft_suggests_parent_blocks(client):
    r = client.get("/api/registry/draft")
    assert r.status_code == 200
    assert b"blocks:" in r.data
    # private space collapses to its RFC1918 parent rather than per-leg /24s
    assert b"10.0.0.0/8" in r.data


def test_registry_add_declares_block_for_unplaced_subnet(client):
    before = client.get("/api/audit").get_json()
    assert "192.168.77.0/24" in before["unregistered_subnets"]
    r = client.post("/api/registry/add", json={
        "prefix": "192.168.77.0/24", "kind": "private",
        "where": "DR1.GRT.RVW:eth0.1"})
    assert r.status_code == 200
    body = r.get_json()
    assert body["registered"] == "192.168.77.0/24"
    # the subnet is now placed inside the new block, not unregistered
    assert "192.168.77.0/24" not in body["audit"]["unregistered_subnets"]
    block = next(b for b in body["audit"]["blocks"]
                 if b["prefix"] == "192.168.77.0/24")
    assert [s["prefix"] for s in block["subnets"]] == ["192.168.77.0/24"]
    # a second add of covered space is refused
    r = client.post("/api/registry/add", json={
        "prefix": "192.168.77.0/24", "kind": "private"})
    assert r.status_code == 409


def test_hide_removes_subnet_from_map_but_not_from_audit(client):
    before = client.get("/api/audit").get_json()
    target = "10.201.3.0/24"
    assert any(s["prefix"] == target
               for b in before["blocks"] for s in b["subnets"])
    findings_before = before["stats"]["findings"]

    r = client.post("/api/registry/hide", json={"prefix": target})
    assert r.status_code == 200
    after = r.get_json()["audit"]
    assert not any(s["prefix"] == target
                   for b in after["blocks"] for s in b["subnets"])
    assert target in after["hidden"]
    # hiding is display-only: the checks still saw everything
    assert after["stats"]["findings"] == findings_before

    r = client.post("/api/registry/hide",
                    json={"prefix": target, "hidden": False})
    restored = r.get_json()["audit"]
    assert any(s["prefix"] == target
               for b in restored["blocks"] for s in b["subnets"])
    assert target not in restored["hidden"]


def test_hide_rejects_bad_prefix(client):
    assert client.post("/api/registry/hide",
                       json={"prefix": "nope"}).status_code == 400


def test_registry_add_rejects_garbage(client):
    assert client.post("/api/registry/add", json={
        "prefix": "not-a-net", "kind": "public"}).status_code == 400
    assert client.post("/api/registry/add", json={
        "prefix": "192.0.2.0/24", "kind": "bogus"}).status_code == 400


def test_recollect_unknown_router_404(client):
    client.get("/api/audit")  # prime the snapshot cache
    r = client.post("/api/router/nope/recollect")
    assert r.status_code == 404


def test_recollect_persists_merged_snapshot(tmp_path, monkeypatch):
    """A successful per-router retry must survive an app restart."""
    from conformity import collect
    from conformity.server import create_app

    os.chdir(ROOT)
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        f"data:\n  source: file\n  dir: {data_dir}\n"
        f"  snapshot_file: data/demo_snapshot.json\n"
        f"registry:\n  file: data/demo_prefixes.yaml\n")
    app = create_app(str(cfg_file))
    app.testing = True
    c = app.test_client()

    snap = c.get("/api/audit").get_json()
    rid = next(n["id"] for n in snap["topology"]["nodes"]
               if n["type"] == "core")
    fixed = {"id": rid, "name": "CR1.RBY.RVW", "address": "10.101.0.1",
             "kind": "routeros", "role": "core", "reachable": True,
             "error": None, "identity": "retried", "version": "7",
             "interfaces": [], "arp": [], "dhcp_servers": [], "leases": [],
             "probes": {}}
    monkeypatch.setattr(collect, "collect_router", lambda cfg, d: fixed)
    # file-source snapshots aren't persisted; mark it live to exercise saving
    monkeypatch.setattr(collect, "get_snapshot",
                        lambda cfg, refresh=False: {
                            **collect.collect_file("data/demo_snapshot.json"),
                            "source": "live"})
    c.get("/api/audit?refresh=1")
    r = c.post(f"/api/router/{rid}/recollect")
    assert r.status_code == 200

    saved = json.loads((data_dir / "last_snapshot.json").read_text())
    got = next(x for x in saved["routers"] if x["id"] == rid)
    assert got["identity"] == "retried"


def test_api_is_unauthenticated(client):
    """No token, no loopback restriction — the VPN is the boundary.

    Pinned deliberately: the previous behaviour 401'd a non-loopback caller
    when no token was set, so *clearing* the config made the API stricter
    rather than open. Anyone re-adding a gate should have to change this.
    """
    r = client.get("/api/audit", environ_overrides={"REMOTE_ADDR": "203.0.113.9"})
    assert r.status_code == 200
