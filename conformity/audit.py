"""Audit pipeline — snapshot + registry in, findings/ipam/topology out."""
import datetime
import ipaddress
import json
import os
import re

from .checks import ALL_CHECKS, INFRA_ROLES
from .ipam import build_ipam, mgmt_networks
from .topology import build_topology

DEFAULT_UPSTREAM_PATTERN = "transit|upstream|wan"


def build_ctx(snap: dict, reg, cfg: dict | None = None) -> dict:
    """Indexes shared by all checks: who owns which MAC/IP, what's a gateway."""
    devices = snap.get("uisp", {}).get("devices", [])
    router_ids = {r["id"] for r in snap["routers"]}

    # Upstream/transit interfaces (not our networks, not our concern).
    up_pat = ((cfg or {}).get("routers") or {}).get(
        "upstream_interfaces", DEFAULT_UPSTREAM_PATTERN)
    upstream = set()
    if up_pat:
        rx = re.compile(up_pat, re.I)
        for r in snap["routers"]:
            for itf in r.get("interfaces", []):
                if rx.search(itf.get("name") or ""):
                    upstream.add((r["id"], itf["name"]))

    infra_by_mac, infra_ips, router_macs = {}, {}, set()
    for d in devices:
        role = (d.get("role") or "").lower()
        mac = (d.get("mac") or "").lower()
        if d.get("id") in router_ids:
            if mac:
                router_macs.add(mac)
            continue
        if role in INFRA_ROLES and mac:
            infra_by_mac[mac] = d
            if d.get("ip"):
                infra_ips[d["ip"]] = d.get("name", "")

    router_own_ips, router_own_macs, gateway_ips, iface_vlan = {}, set(), {}, {}
    for r in snap["routers"]:
        for itf in r.get("interfaces", []):
            iface_vlan[(r["id"], itf["name"])] = itf.get("vlan_id")
            for cidr in itf.get("addresses", []):
                try:
                    ip = str(ipaddress.ip_interface(cidr).ip)
                except ValueError:
                    continue
                router_own_ips[ip] = r["name"]
                gateway_ips[ip] = r["id"]
        for a in r.get("arp", []):
            if a.get("ip") in router_own_ips and a.get("mac"):
                router_own_macs.add(a["mac"].lower())

    crm_ips = {}
    for s in snap.get("crm", {}).get("services", []):
        for ip in s.get("ips", []):
            crm_ips[ip.split("/")[0]] = s.get("name") or f"service {s.get('id')}"

    leased_ips = set()
    for r in snap["routers"]:
        for l in r.get("leases", []):
            if l.get("ip") and l.get("status") in ("bound", "waiting", ""):
                leased_ips.add(l["ip"])

    mac_owner = {}
    for r in snap["routers"]:
        for l in r.get("leases", []):
            if l.get("mac") and l.get("hostname"):
                mac_owner[l["mac"].lower()] = l["hostname"]
    for mac, d in infra_by_mac.items():
        mac_owner[mac] = d.get("name", "")

    return {
        "infra_by_mac": infra_by_mac, "infra_ips": infra_ips,
        "router_macs": router_macs, "router_own_macs": router_own_macs,
        "router_own_ips": router_own_ips, "gateway_ips": gateway_ips,
        "iface_vlan": iface_vlan, "crm_ips": crm_ips,
        "leased_ips": leased_ips, "mac_owner": mac_owner,
        "upstream": upstream,
    }


def run(snap: dict, reg, cfg: dict | None = None) -> dict:
    ctx = build_ctx(snap, reg, cfg)
    # Management space is defined by the interfaces (vlan101), so derive it
    # from discovery before the checks that judge against it run.
    reg.set_mgmt_networks(mgmt_networks(snap, reg, ctx["upstream"]))
    findings = []
    for check in ALL_CHECKS:
        findings.extend(check(snap, reg, ctx))
    sev_order = {"crit": 0, "warn": 1, "info": 2}
    findings.sort(key=lambda f: (sev_order.get(f["severity"], 3), f["kind"], f["id"]))

    rogue_ips = {f["evidence"]["ip"] for f in findings if f["kind"] == "rogue-ip"}
    blocks, unplaced = build_ipam(snap, reg, ctx, rogue_ips)
    topo = build_topology(snap, findings)

    return {
        "ts": snap.get("ts"),
        "source": snap.get("source"),
        "age_s": snap.get("age_s"),
        "live_error": snap.get("live_error"),
        "registry_empty": reg.empty,
        "findings": findings,
        "blocks": blocks,
        "hidden": sorted(reg.hidden),
        "unregistered_subnets": unplaced,
        "topology": topo,
        "stats": {
            "routers": len(snap["routers"]),
            "devices": len(snap.get("uisp", {}).get("devices", [])),
            "findings": len(findings),
            "crit": sum(1 for f in findings if f["severity"] == "crit"),
            "rogues": len(rogue_ips),
            "blocks": len(blocks),
            "subnets": sum(len(b["subnets"]) for b in blocks),
        },
    }


def save_audit(result: dict, data_dir: str, keep: int = 30) -> str:
    """Archive a timestamped result for history/diffing; prune old ones."""
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    adir = os.path.join(data_dir, "audits")
    os.makedirs(adir, exist_ok=True)
    path = os.path.join(adir, f"audit_{ts}.json")
    slim = {k: v for k, v in result.items() if k != "topology"}
    with open(path, "w") as f:
        json.dump(slim, f, indent=1)
    olds = sorted(p for p in os.listdir(adir) if p.startswith("audit_"))
    for p in olds[:-keep]:
        os.remove(os.path.join(adir, p))
    return path


def diff_previous(result: dict, data_dir: str) -> dict:
    """Compare finding ids against the most recent archived audit."""
    adir = os.path.join(data_dir, "audits")
    if not os.path.isdir(adir):
        return {"new": [], "resolved": []}
    olds = sorted(p for p in os.listdir(adir) if p.startswith("audit_"))
    if not olds:
        return {"new": [], "resolved": []}
    with open(os.path.join(adir, olds[-1])) as f:
        prev = json.load(f)
    prev_ids = {x["id"] for x in prev.get("findings", [])}
    cur_ids = {x["id"] for x in result["findings"]}
    return {"new": sorted(cur_ids - prev_ids),
            "resolved": sorted(prev_ids - cur_ids)}
