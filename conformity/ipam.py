"""IPAM — a two-level address map.

Level 1: the blocks declared in the registry (what we own).
Level 2: the subnets actually configured on router interfaces, discovered
         and placed inside their parent block, classified by the interface
         carrying them (mgmt / customer / link / loopback / lan).

Each block reports allocation utilization (how much of it is carved into
configured subnets) and each child reports host utilization (how many of
its addresses are in use), classified as:
    gateway | static | infra | lease | active (arp only) | rogue | free
"""
import ipaddress
from collections import defaultdict

from .registry import KIND_MGMT, classify_subnet


def _in_net(ip: str, net) -> bool:
    try:
        return ipaddress.ip_address(ip) in net
    except ValueError:
        return False


def discover_subnets(snap: dict, reg, upstream=()) -> list[dict]:
    """Every prefix configured on a router interface, deduped, with the
    interfaces that carry it. Loopback, ignored prefixes, ignored
    interfaces (container bridges) and upstream links are left out."""
    found: dict[str, dict] = {}
    for r in snap["routers"]:
        for itf in r.get("interfaces", []):
            if reg.iface_ignored(itf.get("name", "")):
                continue
            if (r["id"], itf["name"]) in upstream:
                continue  # provider-facing — not our space
            for cidr in itf.get("addresses", []):
                try:
                    ifc = ipaddress.ip_interface(cidr)
                except ValueError:
                    continue
                net = ifc.network
                if str(net.network_address).startswith("127."):
                    continue
                if reg.net_ignored(net):
                    continue
                key = str(net)
                entry = found.setdefault(key, {
                    "prefix": key, "net": net, "kind": classify_subnet(net, itf),
                    "on": [], "routers": [], "gateways": [],
                })
                entry["on"].append(f"{r['name']}:{itf['name']}")
                if r["name"] not in entry["routers"]:
                    entry["routers"].append(r["name"])
                entry["gateways"].append(str(ifc.ip))
                # A mgmt classification from any carrying interface wins.
                if classify_subnet(net, itf) == KIND_MGMT:
                    entry["kind"] = KIND_MGMT
    for key, entry in found.items():
        override = reg.overrides.get(key)
        if override:
            entry["kind"] = override.get("kind", entry["kind"])
            entry["note"] = override.get("note", "")
    return sorted(found.values(),
                  key=lambda e: (e["net"].version,
                                 int(e["net"].network_address),
                                 e["net"].prefixlen))


def _classify_addresses(net, reg, ctx, arp_by_ip, lease_by_ip, rogue_ips,
                        enumerate_all: bool) -> list[dict]:
    if enumerate_all:
        candidates = [str(h) for h in net.hosts()]
    else:
        seen = (set(ctx["router_own_ips"]) | set(reg.static)
                | set(ctx["infra_ips"]) | set(lease_by_ip) | set(arp_by_ip))
        candidates = sorted((ip for ip in seen if _in_net(ip, net)),
                            key=lambda s: ipaddress.ip_address(s))
    out = []
    for ip in candidates:
        e = {"ip": ip, "state": "free", "mac": "", "label": "", "router": None}
        if ip in ctx["router_own_ips"]:
            e.update(state="gateway", label=ctx["router_own_ips"][ip])
        elif ip in reg.static:
            e.update(state="static", label=reg.static[ip].get("owner", "static"))
        elif ip in ctx["infra_ips"]:
            e.update(state="infra", label=ctx["infra_ips"][ip])
        elif ip in lease_by_ip:
            r, l = lease_by_ip[ip]
            e.update(state="lease", mac=l.get("mac", ""),
                     label=l.get("hostname") or ctx["mac_owner"].get(l.get("mac", ""), ""),
                     router=r["name"])
        elif ip in arp_by_ip:
            r, a = arp_by_ip[ip]
            e.update(state="rogue" if ip in rogue_ips else "active",
                     mac=a.get("mac", ""), router=r["name"],
                     label=ctx["mac_owner"].get(a.get("mac", ""), ""))
        if ip in ctx["crm_ips"] and e["state"] in ("active", "lease") and not e["label"]:
            e["label"] = ctx["crm_ips"][ip]
        out.append(e)
    return out


def build_ipam(snap: dict, reg, ctx: dict, rogue_ips: set[str]):
    """Returns (blocks, unplaced) — the hierarchy, and discovered subnets
    that fall outside every declared block (things to declare or ignore)."""
    arp_by_ip, lease_by_ip = {}, {}
    for r in snap["routers"]:
        for a in r.get("arp", []):
            if a.get("ip") and a.get("complete", True):
                arp_by_ip.setdefault(a["ip"], (r, a))
        for l in r.get("leases", []):
            if l.get("ip"):
                lease_by_ip.setdefault(l["ip"], (r, l))

    subnets = discover_subnets(snap, reg, ctx.get("upstream", ()))

    blocks = []
    for b in reg.blocks:
        if reg.is_hidden(b["prefix"]):
            continue
        children = [s for s in subnets
                    if (s["net"].subnet_of(b["net"]) or s["net"] == b["net"])
                    and not reg.is_hidden(s["prefix"])]
        kids = []
        allocated = 0
        for s in children:
            net = s["net"]
            enumerate_all = net.num_addresses <= 1024
            entries = _classify_addresses(net, reg, ctx, arp_by_ip,
                                          lease_by_ip, rogue_ips, enumerate_all)
            used = sum(1 for e in entries if e["state"] != "free")
            size = net.num_addresses - 2 if net.prefixlen < 31 \
                else net.num_addresses
            allocated += net.num_addresses
            kids.append({
                "prefix": s["prefix"], "kind": s["kind"], "on": s["on"],
                "routers": s["routers"], "gateways": s["gateways"],
                "note": s.get("note", ""),
                "size": size, "used": used, "free": max(size - used, 0),
                "enumerated": enumerate_all,
                "grant_candidates":
                    [e["ip"] for e in entries if e["state"] == "free"][:16]
                    if s["kind"] != KIND_MGMT else [],
                "addresses": entries,
            })
        blocks.append({
            "prefix": b["prefix"], "kind": b.get("kind", "public"),
            "note": b.get("note", ""),
            "size": b["net"].num_addresses,
            "allocated": allocated,
            "unallocated": max(b["net"].num_addresses - allocated, 0),
            "subnets": kids,
            "used": sum(k["used"] for k in kids),
        })

    blocks.sort(key=lambda b: (0 if b["kind"] == "public" else 1,
                               ipaddress.ip_network(b["prefix"]).version,
                               int(ipaddress.ip_network(b["prefix"]).network_address),
                               ipaddress.ip_network(b["prefix"]).prefixlen))

    unplaced = {}
    for s in subnets:
        if reg.block_for(s["net"]) is None and not reg.is_hidden(s["prefix"]):
            unplaced[s["prefix"]] = sorted(s["on"])
    return blocks, unplaced


def mgmt_networks(snap: dict, reg, upstream=()) -> list:
    """The discovered subnets that are management space."""
    return [s["net"] for s in discover_subnets(snap, reg, upstream)
            if s["kind"] == KIND_MGMT]
