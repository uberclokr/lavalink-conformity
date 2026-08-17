import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from conformity.topology import build_topology  # noqa: E402


def _router(rid, name, role):
    return {"id": rid, "name": name, "address": "", "kind": "routeros",
            "role": role, "reachable": True, "error": None,
            "interfaces": [], "arp": [], "dhcp_servers": [], "leases": [],
            "probes": {}}


def _snap():
    """CR + two DRs. UISP data-links connect the CR only to its local radio
    JSP.RBY.RVW (the backhaul toward JSP); nothing links either DR. The site
    naming convention must attach DR1.JSP via the radio, and DR1.GRT (no
    radio anywhere) must fall back to an assumed core uplink."""
    devices = [
        {"id": "cr", "name": "CR1.RBY.RVW", "mac": "aa:00:00:00:00:01",
         "ip": "10.101.0.1", "model": "CCR", "role": "router", "site": "RBY"},
        {"id": "dr-jsp", "name": "DR1.JSP.RVW", "mac": "aa:00:00:00:00:02",
         "ip": "10.101.1.1", "model": "UISP-R", "role": "router", "site": "JSP"},
        {"id": "dr-grt", "name": "DR1.GRT.RVW", "mac": "aa:00:00:00:00:03",
         "ip": "10.101.2.1", "model": "UISP-R", "role": "router", "site": "GRT"},
        {"id": "radio", "name": "JSP.RBY.RVW", "mac": "aa:00:00:00:00:04",
         "ip": "10.101.0.4", "model": "AF60", "role": "ap", "site": "RBY"},
        {"id": "ap-jsp", "name": "AP1.JSP.RVW", "mac": "aa:00:00:00:00:05",
         "ip": "10.101.1.10", "model": "Rocket", "role": "ap", "site": "JSP"},
        {"id": "st1", "name": "Customer One", "mac": "aa:00:00:00:00:06",
         "ip": "10.101.1.100", "model": "LiteBeam", "role": "station", "site": "JSP"},
    ]
    links = [
        {"from": "cr", "to": "radio"},
        {"from": "ap-jsp", "to": "dr-jsp"},   # arbitrary UISP direction
        {"from": "st1", "to": "ap-jsp"},
    ]
    routers = [_router("cr", "CR1.RBY.RVW", "core"),
               _router("dr-jsp", "DR1.JSP.RVW", "distribution"),
               _router("dr-grt", "DR1.GRT.RVW", "distribution")]
    return {"routers": routers, "uisp": {"devices": devices, "links": links},
            "crm": {"services": []}}


def _edges(topo):
    return {(e["from"], e["to"]): e for e in topo["edges"]}


def test_site_naming_attaches_dr_via_backhaul_radio():
    topo = build_topology(_snap(), [])
    edges = _edges(topo)
    assert ("cr", "radio") in edges
    assert ("radio", "dr-jsp") in edges
    assert not edges[("radio", "dr-jsp")].get("assumed")


def test_arbitrary_link_direction_is_oriented_downstream():
    topo = build_topology(_snap(), [])
    edges = _edges(topo)
    assert ("dr-jsp", "ap-jsp") in edges  # despite UISP saying ap -> dr


def test_orphan_dr_gets_assumed_core_uplink():
    topo = build_topology(_snap(), [])
    edges = _edges(topo)
    assert edges[("cr", "dr-grt")].get("assumed") is True


def _relay_snap():
    """The relay pattern: a relay dish (infra-named station) bridges a stray
    AP to a real AP, and a customer-owned isolated limb must vanish."""
    devices = [
        {"id": "cr", "name": "CR1.RBY.RVW", "mac": "aa:00:00:00:01:01",
         "ip": "10.101.0.1", "model": "CCR", "role": "router", "site": "RBY"},
        {"id": "ap-jsp", "name": "AP3.JSP.RVW", "mac": "aa:00:00:00:01:02",
         "ip": "10.101.2.13", "model": "Rocket", "role": "ap", "site": "JSP"},
        {"id": "ptp-grt", "name": "PTP1.GRT.RVW", "mac": "aa:00:00:00:01:03",
         "ip": "10.101.2.214", "model": "Wave-LR", "role": "station", "site": "GRT"},
        {"id": "ap-grt", "name": "AP1.GRT.RVW", "mac": "aa:00:00:00:01:04",
         "ip": "10.101.2.254", "model": "NBE", "role": "ap", "site": "GRT"},
        {"id": "st-cust", "name": "LiteBeam 5AC", "mac": "aa:00:00:00:01:05",
         "ip": "10.101.2.160", "model": "LiteBeam", "role": "station", "site": "X"},
        # isolated .RVW AP with no links: adopted via its mgmt /24 (10.101.2.x
        # is dominated by GRT infra on the main tree)
        {"id": "ap-opl", "name": "AP1.OPL.RVW", "mac": "aa:00:00:00:01:06",
         "ip": "10.101.2.230", "model": "Rocket", "role": "ap", "site": "OPL"},
        # customer-owned isolated gear: pruned
        {"id": "nano", "name": "NanoStation loco M2", "mac": "aa:00:00:00:01:07",
         "ip": "192.168.1.20", "model": "NS", "role": "ap", "site": "cust"},
    ]
    links = [
        {"from": "cr", "to": "ap-jsp"},
        {"from": "ptp-grt", "to": "ap-jsp"},
        {"from": "ptp-grt", "to": "ap-grt"},
        {"from": "st-cust", "to": "ap-grt"},
    ]
    return {"routers": [_router("cr", "CR1.RBY.RVW", "core")],
            "uisp": {"devices": devices, "links": links},
            "crm": {"services": []}}


def test_relay_dish_stays_structural():
    topo = build_topology(_relay_snap(), [])
    edges = _edges(topo)
    types = {n["id"]: n["type"] for n in topo["nodes"]}
    assert types["ptp-grt"] == "relay"
    assert ("ap-jsp", "ptp-grt") in edges
    assert ("ptp-grt", "ap-grt") in edges


def test_ordinary_station_still_groups():
    topo = build_topology(_relay_snap(), [])
    groups = [n for n in topo["nodes"] if n["type"] == "customers"]
    members = {m["id"] for g in groups for m in g["members"]}
    assert "st-cust" in members and "ptp-grt" not in members


def test_isolated_infra_ap_adopted_by_subnet():
    topo = build_topology(_relay_snap(), [])
    edges = _edges(topo)
    incoming = {b: e for (a, b), e in edges.items()}
    assert "ap-opl" in incoming
    assert incoming["ap-opl"].get("assumed") is True
    # attached to infra inside its own /24, not floating
    parent = next(a for (a, b) in edges if b == "ap-opl")
    assert parent in ("ap-jsp", "ptp-grt", "ap-grt")


def test_customer_gear_is_pruned():
    topo = build_topology(_relay_snap(), [])
    assert not any(n["id"] == "nano" for n in topo["nodes"])


def test_every_dr_reaches_the_core():
    topo = build_topology(_snap(), [])
    children = {}
    for e in topo["edges"]:
        children.setdefault(e["from"], []).append(e["to"])
    seen, stack = set(), ["cr"]
    while stack:
        cur = stack.pop()
        seen.add(cur)
        stack.extend(children.get(cur, []))
    assert {"dr-jsp", "dr-grt"} <= seen
