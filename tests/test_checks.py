import subprocess
import sys
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from conformity import audit  # noqa: E402
from conformity.collect import collect_file  # noqa: E402
from conformity.registry import load_registry, Registry  # noqa: E402


@pytest.fixture(scope="module")
def demo():
    subprocess.run([sys.executable, os.path.join(ROOT, "tools", "make_demo_data.py")],
                   check=True, capture_output=True)
    snap = collect_file(os.path.join(ROOT, "data", "demo_snapshot.json"))
    reg = load_registry(os.path.join(ROOT, "data", "demo_prefixes.yaml"))
    return audit.run(snap, reg)


def kinds(result):
    return sorted({f["kind"] for f in result["findings"]})


def test_every_seeded_violation_is_found(demo):
    assert kinds(demo) == ["arp-conflict", "bridge-leak", "cpe-vlan", "dhcp-leak",
                           "dup-ip", "exposed-cpe", "rogue-ip", "vlan-firewall"]


def test_exactly_one_finding_per_kind(demo):
    # the demo seeds precisely one violation of each check — extras mean a
    # false positive crept into a check
    assert len(demo["findings"]) == 8


def test_only_true_address_collisions_are_flagged(demo):
    """Garnet and Beryl both hold 203.0.113.193 — a real conflict. The mgmt
    /16 shared across every router, and the narrower customer subnets nested
    inside the core's /25, are members of a segment, not redeclarations."""
    dups = [f for f in demo["findings"] if f["kind"] == "dup-ip"]
    assert len(dups) == 1
    assert dups[0]["evidence"]["ip"] == "203.0.113.193"
    assert {h["router"] for h in dups[0]["evidence"]["held_by"]} == {
        "DR1.GRT.RVW", "DR1.BRL.RVW"}


def test_nested_and_shared_subnets_are_not_flagged(demo):
    """The core serves 203.0.113.0/25 while Jasper sits on .129/26 inside it,
    and every router holds an address in the 10.101/16 mgmt L2 — none of
    that is a fault."""
    titles = " ".join(f["title"] for f in demo["findings"]
                      if f["kind"] == "dup-ip")
    assert "10.101" not in titles
    assert "203.0.113.129" not in titles and "203.0.113.1 " not in titles


def test_gateway_arp_conflict_is_critical(demo):
    conf = [f for f in demo["findings"] if f["kind"] == "arp-conflict"]
    assert conf[0]["severity"] == "crit"
    assert conf[0]["evidence"]["ip"] == "203.0.113.129"


def test_rogue_is_the_unaccounted_ip(demo):
    rogues = [f for f in demo["findings"] if f["kind"] == "rogue-ip"]
    assert [f["evidence"]["ip"] for f in rogues] == ["203.0.113.61"]


def test_leased_and_crm_ips_are_not_rogue(demo):
    rogue_ips = {f["evidence"]["ip"] for f in demo["findings"]
                 if f["kind"] == "rogue-ip"}
    assert "203.0.113.23" not in rogue_ips   # leased (exposed, but known)
    assert "203.0.113.130" not in rogue_ips  # ordinary customer lease


def test_finding_ids_are_stable(demo):
    ids = [f["id"] for f in demo["findings"]]
    assert len(ids) == len(set(ids))
    snap = collect_file(os.path.join(ROOT, "data", "demo_snapshot.json"))
    reg = load_registry(os.path.join(ROOT, "data", "demo_prefixes.yaml"))
    again = audit.run(snap, reg)
    assert ids == [f["id"] for f in again["findings"]]


def test_ipam_address_accounting(demo):
    subnets = {s["prefix"]: s for b in demo["blocks"] for s in b["subnets"]}
    assert not subnets["10.101.0.0/16"]["enumerated"]
    core = subnets["203.0.113.0/25"]
    states = {a["ip"]: a["state"] for a in core["addresses"]}
    assert states["203.0.113.1"] == "gateway"
    assert states["203.0.113.5"] == "static"
    assert states["203.0.113.23"] == "lease"
    assert states["203.0.113.61"] == "rogue"
    assert core["grant_candidates"]
    assert all(states[g] == "free" for g in core["grant_candidates"])


def test_blocks_grouped_public_first_then_numeric(demo):
    assert [b["prefix"] for b in demo["blocks"]] == [
        "203.0.113.0/24", "10.101.0.0/16", "10.201.0.0/16"]
    assert [b["kind"] for b in demo["blocks"]] == ["public", "private", "private"]


def test_discovered_subnets_nest_inside_their_block(demo):
    by_prefix = {b["prefix"]: b for b in demo["blocks"]}
    public = by_prefix["203.0.113.0/24"]
    assert {s["prefix"] for s in public["subnets"]} == {
        "203.0.113.0/25", "203.0.113.128/26", "203.0.113.192/27"}
    mgmt = by_prefix["10.101.0.0/16"]
    assert [s["prefix"] for s in mgmt["subnets"]] == ["10.101.0.0/16"]
    # allocation utilization is block-level, host utilization is child-level
    assert public["allocated"] == 128 + 64 + 32
    assert all("used" in s and "size" in s for s in public["subnets"])


def test_subnets_classified_by_interface(demo):
    kinds = {s["prefix"]: s["kind"]
             for b in demo["blocks"] for s in b["subnets"]}
    assert kinds["10.101.0.0/16"] == "mgmt"        # vlan101
    assert kinds["203.0.113.0/25"] == "customer"   # vlan1
    assert kinds["10.201.3.0/24"] == "customer"


def test_subnets_outside_every_block_are_reported(demo):
    # declared blocks cover the rest; this leg is in space we never declared
    assert "192.168.77.0/24" in demo["unregistered_subnets"]
    assert "10.201.3.0/24" not in demo["unregistered_subnets"]


def test_upstream_is_out_of_scope(demo):
    # the transit interface carries the provider's network: its subnet is not
    # "unregistered" and its seeded ARP conflict must not fire
    assert "198.51.100.0/30" not in demo["unregistered_subnets"]
    conflict_ips = {f["evidence"]["ip"] for f in demo["findings"]
                    if f["kind"] == "arp-conflict"}
    assert "198.51.100.1" not in conflict_ips


def test_topology_collapses_customers(demo):
    t = demo["topology"]
    groups = [n for n in t["nodes"] if n["type"] == "customers"]
    assert groups and all(n["count"] == len(n["members"]) for n in groups)
    core = [n for n in t["nodes"] if n["type"] == "core"]
    assert len(core) == 1 and core[0]["findings"] >= 1


def test_empty_registry_flags_nothing_as_rogue(demo):
    snap = collect_file(os.path.join(ROOT, "data", "demo_snapshot.json"))
    res = audit.run(snap, Registry(None))
    assert res["registry_empty"]
    assert not [f for f in res["findings"] if f["kind"] == "rogue-ip"]
