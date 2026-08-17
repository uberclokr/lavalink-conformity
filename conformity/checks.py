"""Conformity checks.

Each check takes (snapshot, registry, ctx) and yields finding dicts:

    {"id": stable-string, "kind": str, "severity": "crit"|"warn"|"info",
     "title": str, "detail": str, "router": router-id|None,
     "evidence": dict, "proposal": str|None}

The id is stable across runs (used for acks and new/resolved diffing).
Proposals are paste-ready commands — this app never applies them itself.

ctx is built once by audit.run(): device-by-mac/ip indexes, CRM ip set, etc.
"""
import ipaddress
from collections import defaultdict


INFRA_ROLES = {"ap", "station", "router", "gateway", "switch", "wireless"}


def _f(kind, sev, title, detail, router=None, evidence=None, proposal=None, key=""):
    return {
        "id": f"{kind}:{router or '-'}:{key}",
        "kind": kind, "severity": sev, "title": title, "detail": detail,
        "router": router, "evidence": evidence or {}, "proposal": proposal,
    }


def _is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _out_of_scope(r, a, reg, ctx) -> bool:
    """ARP entries on upstream interfaces or inside ignored prefixes are not
    our network and not our concern."""
    if (r["id"], a.get("interface")) in ctx["upstream"]:
        return True
    ip = a.get("ip")
    return bool(ip) and reg.is_ignored(ip)


# ---------------------------------------------------------------- checks --

def check_duplicate_addresses(snap, reg, ctx):
    """Two routers must never hold the same IP address.

    Overlapping *prefixes* are not by themselves a fault: a router sitting
    on a subnet with a broader or narrower mask than its neighbour is just a
    downstream member of that segment, not a redeclaration of it — gateways
    take the first address and everything else is a member. Only an actual
    address collision breaks routing, so that is all this flags.

    Same-router duplicates are left alone: a loopback deliberately mirroring
    a LAN address is normal practice, and a router would reject a genuine
    conflict with itself."""
    holders = defaultdict(list)
    for r in snap["routers"]:
        for itf in r.get("interfaces", []):
            if (r["id"], itf["name"]) in ctx["upstream"]:
                continue
            if reg.iface_ignored(itf.get("name", "")):
                continue  # container bridges (docker0, br-unms) aren't ours
            for cidr in itf.get("addresses", []):
                try:
                    ifc = ipaddress.ip_interface(cidr)
                except ValueError:
                    continue
                ip = str(ifc.ip)
                if ip.startswith("127.") or reg.net_ignored(ifc.network):
                    continue
                holders[ip].append((r, itf, cidr))

    for ip, where in sorted(holders.items()):
        routers = {r["id"]: r for r, _, _ in where}
        if len(routers) < 2:
            continue
        names = sorted(r["name"] for r in routers.values())
        first, second = names[0], names[1]
        other = next(r for r, _, _ in where if r["name"] == second)
        yield _f(
            "dup-ip", "crit",
            f"Duplicate address {ip} on {first} and {second}",
            f"{ip} is configured on "
            + " and on ".join(f"{r['name']}:{i['name']} ({c})"
                              for r, i, c in where)
            + ". Two devices answering one address breaks routing and looks "
              "identical to ARP poisoning downstream.",
            router=where[0][0]["id"],
            evidence={"ip": ip,
                      "held_by": [{"router": r["name"], "interface": i["name"],
                                   "cidr": c} for r, i, c in where]},
            proposal=(f"# confirm which device should own {ip}, then on the\n"
                      f"# other (RouterOS):\n"
                      f"/ip address remove [find address~\"^{ip}/\"]\n"
                      f"# EdgeOS: delete interfaces ethernet <if> address {ip}/<len>"),
            key=ip)


def check_arp_conflicts(snap, reg, ctx):
    """Same IP with >1 MAC (poisoning / duplicate host), and MACs claiming
    many IPs on customer VLANs (spoofing candidate)."""
    by_ip = defaultdict(set)
    where = defaultdict(list)
    for r in snap["routers"]:
        for a in r.get("arp", []):
            if not a.get("mac") or not a.get("complete", True):
                continue
            if _out_of_scope(r, a, reg, ctx):
                continue
            by_ip[a["ip"]].add(a["mac"])
            where[a["ip"]].append((r, a))
    for ip, macs in by_ip.items():
        if len(macs) > 1:
            sites = [{"router": r["name"], "interface": a["interface"], "mac": a["mac"]}
                     for r, a in where[ip]]
            gateway_ip = ctx["gateway_ips"].get(ip)
            sev = "crit" if gateway_ip else "warn"
            yield _f(
                "arp-conflict", sev,
                f"{ip} answered by {len(macs)} different MACs"
                + (" (a gateway address!)" if gateway_ip else ""),
                "Multiple MACs claim the same IP across ARP tables — a "
                "duplicate static assignment, or active ARP poisoning if one "
                "MAC is unrecognized.",
                router=where[ip][0][0]["id"],
                evidence={"ip": ip, "macs": sorted(macs), "seen": sites},
                proposal=("# identify the offender, then on the serving router:\n"
                          f"/ip arp print where address={ip}\n"
                          "# consider enabling arp=reply-only + static ARP on that leg"),
                key=ip)


def check_bridging_leaks(snap, reg, ctx):
    """RFC1918 sources visible in ARP on customer-facing (vlan1) or upstream
    interfaces that should carry only registry space = customer leaking their
    LAN upstream (bridged CPE, mis-natted router)."""
    if reg.empty:
        return  # nothing declared yet — can't tell a leak from our own space
    for r in snap["routers"]:
        v1_names = {i["name"] for i in r.get("interfaces", [])
                    if i.get("vlan_id") == 1}
        for a in r.get("arp", []):
            ip = a.get("ip", "")
            if a.get("interface") not in v1_names or not _is_private(ip):
                continue
            if reg.is_ours(ip) or ip in ctx["router_own_ips"]:
                continue
            if _out_of_scope(r, a, reg, ctx):
                continue
            yield _f(
                "bridge-leak", "warn",
                f"Private address {ip} leaking on {r['name']} {a['interface']}",
                "An RFC1918 source is ARPing on the customer VLAN but belongs "
                "to no registered prefix — a customer is bridging their LAN "
                "upstream instead of routing/NAT.",
                router=r["id"],
                evidence={"ip": ip, "mac": a.get("mac"), "interface": a["interface"],
                          "customer": ctx["mac_owner"].get(a.get("mac", ""), None)},
                proposal=("# locate the CPE by MAC in UISP, set customer router to NAT,\n"
                          "# or drop inbound RFC1918 on the leg:\n"
                          f"/ip firewall filter add chain=forward in-interface={a['interface']} "
                          "src-address-list=rfc1918 action=drop comment=conformity-leak-guard"),
                key=f"{ip}:{a.get('mac','')}")


def check_dhcp_leaks(snap, reg, ctx):
    """Only CR/DR routers may answer DHCP. Uses router-driven dhcp_discover
    probe results when present."""
    legit_macs = ctx["router_macs"] | ctx["router_own_macs"]
    for r in snap["routers"]:
        for probe in (r.get("probes", {}) or {}).get("dhcp_discover", []):
            for offer in probe.get("offers", []):
                mac = (offer.get("server_mac") or "").lower()
                if mac in legit_macs:
                    continue
                yield _f(
                    "dhcp-leak", "crit",
                    f"Rogue DHCP server {offer.get('server_ip')} on "
                    f"{r['name']} {probe.get('interface')}",
                    "A device that is not a CR/DR answered a DHCP discover on "
                    "this segment. Customers may be handed bogus gateways "
                    "(traffic interception / outage).",
                    router=r["id"],
                    evidence={"server_ip": offer.get("server_ip"), "server_mac": mac,
                              "interface": probe.get("interface"),
                              "owner": ctx["mac_owner"].get(mac)},
                    proposal=("# find the port/leg serving this MAC and disable it;\n"
                              "# on RouterOS legs consider dhcp snooping:\n"
                              f"/interface bridge set [find] dhcp-snooping=yes"),
                    key=f"{probe.get('interface')}:{mac}")


def check_cpe_vlan(snap, reg, ctx):
    """All infrastructure (dishes/APs) must live in vlan101 mgmt space.
    Infra MAC seen with a non-mgmt IP, or on vlan1, is misprovisioned."""
    if not getattr(reg, "_mgmt_nets", None):
        return  # no mgmt space discovered yet — nothing to judge against
    for r in snap["routers"]:
        for a in r.get("arp", []):
            mac = (a.get("mac") or "").lower()
            dev = ctx["infra_by_mac"].get(mac)
            if not dev or not a.get("ip"):
                continue
            if _out_of_scope(r, a, reg, ctx):
                continue
            iface_vlan = ctx["iface_vlan"].get((r["id"], a.get("interface")))
            ok = reg.in_mgmt(a["ip"]) and iface_vlan == 101
            if ok:
                continue
            yield _f(
                "cpe-vlan", "warn",
                f"Infra device {dev['name']} on wrong VLAN/subnet ({a['ip']})",
                f"{dev['model'] or 'Device'} {dev['name']} (an infrastructure "
                f"{dev.get('role')}) was seen on "
                f"{r['name']}:{a.get('interface')} (vlan {iface_vlan}) with "
                f"{a['ip']} — infrastructure belongs in vlan101 mgmt space, "
                "unreachable from customers on vlan1.",
                router=r["id"],
                evidence={"device": dev["name"], "mac": mac, "ip": a["ip"],
                          "interface": a.get("interface"), "vlan": iface_vlan},
                proposal=("# reprovision the dish's mgmt VLAN to 101 in UISP,\n"
                          "# then confirm it takes a vlan101 mgmt address"),
                key=mac)


def check_intervlan_firewall(snap, reg, ctx):
    """vlan1 -> vlan101 must be filtered on every router. Uses crossvlan
    probe results when present."""
    for r in snap["routers"]:
        for p in (r.get("probes", {}) or {}).get("crossvlan", []):
            if not p.get("open"):
                continue
            yield _f(
                "vlan-firewall", "crit",
                f"vlan1 can reach mgmt {p.get('to')} via {r['name']}",
                f"A probe sourced from the customer VLAN ({p.get('from')}) "
                f"reached management target {p.get('to')}"
                + (f" on port {p['port']}" if p.get("port") else "")
                + ". Customers can touch infrastructure.",
                router=r["id"],
                evidence=p,
                proposal=(f"# on {r['name']} (RouterOS):\n"
                          "/ip firewall filter add chain=forward "
                          "in-interface=vlan1 dst-address-list=mgmt "
                          "action=drop comment=conformity-v1-v101\n"
                          "# ensure address-list 'mgmt' covers all vlan101 prefixes"),
                key=f"{p.get('from')}->{p.get('to')}:{p.get('port','')}")


def check_exposed_customers(snap, reg, ctx):
    """Customer routers holding public IPs must not expose mgmt ports on the
    WAN. Uses wan_scan probe results when present."""
    for r in snap["routers"]:
        for s in (r.get("probes", {}) or {}).get("wan_scan", []):
            open_ports = s.get("open_ports") or []
            if not open_ports:
                continue
            mac = (s.get("mac") or "").lower()
            if mac in ctx["router_macs"] or mac in ctx["infra_by_mac"]:
                continue  # our own gear is judged by other checks
            block = reg.block_for(s["ip"]) if s.get("ip") else None
            yield _f(
                "exposed-cpe", "warn",
                f"Customer router {s['ip']} exposes ports {open_ports}",
                "A customer device holding a public address answers on "
                "management ports from the WAN side. Per policy it should be "
                "moved to an RFC1918 address on its leg until secured.",
                router=r["id"],
                evidence={"ip": s["ip"], "mac": mac, "open_ports": open_ports,
                          "block": block["prefix"] if block else None,
                          "customer": ctx["mac_owner"].get(mac)},
                proposal=(f"# move {s['ip']} to a private address on the leg's\n"
                          "# customer pool (static lease), freeing the public IP:\n"
                          f"/ip dhcp-server lease add address=<rfc1918-free> "
                          f"mac-address={mac.upper() if mac else '<mac>'} comment=conformity-relocated"),
                key=s.get("ip", ""))


def check_rogue_addresses(snap, reg, ctx):
    """Active addresses inside our public blocks that neither the registry,
    UISP inventory, CRM services, nor DHCP leases explain — old customers
    still siphoning service, or squatters. Public space only: RFC1918 legs
    churn with DHCP and would drown this in noise."""
    for r in snap["routers"]:
        for a in r.get("arp", []):
            ip = a.get("ip", "")
            mac = (a.get("mac") or "").lower()
            if not ip or not a.get("complete", True):
                continue
            if _out_of_scope(r, a, reg, ctx):
                continue
            block = reg.block_for(ip)
            if not block or block.get("kind") != "public":
                continue
            explained = (
                ip in reg.static
                or ip in ctx["router_own_ips"]
                or ip in ctx["crm_ips"]
                or ip in ctx["leased_ips"]
                or mac in ctx["infra_by_mac"]
                or mac in ctx["router_macs"])
            if explained:
                continue
            yield _f(
                "rogue-ip", "crit",
                f"Unaccounted public address {ip} is active",
                f"{ip} (MAC {mac or 'unknown'}) is live in our block "
                f"{block['prefix']} on {r['name']}:{a.get('interface')} but "
                "matches no CRM service, DHCP lease, static registry entry, "
                "or UISP device — possibly an old customer still siphoning "
                "service.",
                router=r["id"],
                evidence={"ip": ip, "mac": mac, "block": block["prefix"],
                          "interface": a.get("interface")},
                proposal=(f"# confirm, then block while investigating:\n"
                          f"/ip firewall address-list add list=conformity-quarantine "
                          f"address={ip}\n"
                          "/ip firewall filter add chain=forward "
                          "src-address-list=conformity-quarantine action=drop"),
                key=ip)


def check_unreachable(snap, reg, ctx):
    for r in snap["routers"]:
        if not r.get("reachable", True):
            yield _f("unreachable", "warn",
                     f"Could not audit {r['name']}",
                     f"Collector error: {r.get('error')}. Checks below exclude "
                     "this router — its legs are unaudited.",
                     router=r["id"], evidence={"error": r.get("error")},
                     key="conn")


ALL_CHECKS = [
    check_unreachable,
    check_duplicate_addresses,
    check_arp_conflicts,
    check_bridging_leaks,
    check_dhcp_leaks,
    check_cpe_vlan,
    check_intervlan_firewall,
    check_exposed_customers,
    check_rogue_addresses,
]
