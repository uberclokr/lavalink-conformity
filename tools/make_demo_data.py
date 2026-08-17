#!/usr/bin/env python3
"""Generate the fictional Ruby Valley Wireless demo network.

Writes data/demo_snapshot.json (collector-shaped facts + UISP inventory +
CRM services) and, if absent, config/prefixes.yaml (the demo registry).
Re-run any time: deterministic output.

The demo deliberately seeds one violation of every check:
  dup-subnet     dr-beryl reuses dr-garnet's 203.0.113.192/27
  arp-conflict   dr-jasper's gateway .129 answered by a second MAC (poisoning)
  bridge-leak    192.168.1.50 ARPing on dr-garnet vlan1
  dhcp-leak      rogue DHCP offers on dr-opal vlan1
  cpe-vlan       a customer dish landed on vlan1 with a public address
  vlan-firewall  dr-beryl forwards vlan1 -> mgmt ssh
  exposed-cpe    203.0.113.23 answers 80/8291 on its WAN
  rogue-ip       203.0.113.61 active with no lease/CRM/registry record
"""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def mac(seed: int) -> str:
    return f"74:83:c2:{(seed >> 16) & 0xff:02x}:{(seed >> 8) & 0xff:02x}:{seed & 0xff:02x}"


def cust_mac(seed: int) -> str:  # customer-owned gear, different OUI
    return f"a0:63:91:{(seed >> 16) & 0xff:02x}:{(seed >> 8) & 0xff:02x}:{seed & 0xff:02x}"


FIRST = ["Alder", "Birch", "Cedar", "Dawes", "Ellery", "Finch", "Granby",
         "Hollis", "Ingram", "Juno", "Kestrel", "Larkin", "Mercer", "Norwood",
         "Ostrander", "Pruitt", "Quimby", "Renner", "Sutter", "Thatch"]


def main() -> None:
    devices, links, routers, services = [], [], [], []

    # ---- Core --------------------------------------------------------------
    cr = {
        "id": "cr1", "name": "CR1.RBY.RVW", "mac": mac(0x010101),
        "ip": "10.101.0.1", "model": "CCR2004", "role": "router",
        "site": "Ruby Peak", "site_id": "site-pop",
    }
    devices.append(cr)
    cr_facts = {
        "id": "cr1", "name": "CR1.RBY.RVW", "address": "10.101.0.1",
        "kind": "routeros", "role": "core", "identity": "CR1.RBY.RVW",
        "version": "7.15.2", "reachable": True, "error": None,
        "interfaces": [
            {"name": "vlan1", "kind": "vlan", "vlan_id": 1, "parent": "br-trunk",
             "addresses": ["203.0.113.1/25"]},
            {"name": "vlan101", "kind": "vlan", "vlan_id": 101, "parent": "br-trunk",
             "addresses": ["10.101.0.1/16"]},
            {"name": "ether1-transit", "kind": "ether", "vlan_id": None,
             "parent": None, "addresses": ["198.51.100.2/30"]},
        ],
        "arp": [], "dhcp_servers": [
            {"name": "dhcp-v1-core", "interface": "vlan1",
             "pool": "203.0.113.10-203.0.113.120"}],
        "leases": [], "probes": {"dhcp_discover": [], "crossvlan": [], "wan_scan": []},
    }
    routers.append(cr_facts)

    # ---- Distribution sites ------------------------------------------------
    sites = [
        # (id, name, code, site, mgmt_ip, v1_cidr, gw, cust_base, n_aps, n_cust, kind)
        ("dr-jasper", "DR1.JSP.RVW", "JSP", "Jasper Butte", "10.101.1.1",
         "203.0.113.129/26", "203.0.113.129", 130, 2, 14, "edgeos"),
        ("dr-garnet", "DR1.GRT.RVW", "GRT", "Garnet Ridge", "10.101.2.1",
         "203.0.113.193/27", "203.0.113.193", 194, 2, 10, "edgeos"),
        ("dr-opal", "DR1.OPL.RVW", "OPL", "Opal Flats", "10.101.3.1",
         "10.201.3.1/24", "10.201.3.1", 10, 1, 9, "edgeos"),
        ("dr-beryl", "DR1.BRL.RVW", "BRL", "Beryl Creek", "10.101.4.1",
         "203.0.113.193/27", "203.0.113.193", 210, 1, 7, "edgeos"),  # dup-subnet!
    ]

    cust_no = 0
    for si, (rid, rname, code, site, mgmt_ip, v1_cidr, gw, cust_base,
             n_aps, n_cust, kind) in enumerate(sites):
        rmac = mac(0x020000 + si)
        devices.append({"id": rid, "name": rname, "mac": rmac, "ip": mgmt_ip,
                        "model": "UISP-R-Pro", "role": "router", "site": site,
                        "site_id": f"site-{rid}"})
        links.append({"from": "cr1", "to": rid})

        base = ".".join(gw.split(".")[:3])
        facts = {
            "id": rid, "name": rname, "address": mgmt_ip, "kind": kind,
            "role": "distribution", "identity": rname, "version": "2.1.8",
            "reachable": True, "error": None,
            "interfaces": [
                {"name": "eth0.1", "kind": "vlan", "vlan_id": 1, "parent": "eth0",
                 "addresses": [v1_cidr]},
                {"name": "eth0.101", "kind": "vlan", "vlan_id": 101, "parent": "eth0",
                 "addresses": [f"{mgmt_ip}/16"]},
            ],
            "arp": [{"ip": "10.101.0.1", "mac": mac(0x010101),
                     "interface": "eth0.101", "dynamic": True, "complete": True}],
            "dhcp_servers": [{"name": f"dhcp-v1-{rid}", "interface": "eth0.1",
                              "pool": f"{base}.{cust_base}-{base}.{cust_base + n_cust + 5}"}],
            "leases": [],
            "probes": {"dhcp_discover": [
                {"interface": "eth0.1", "offers": [
                    {"server_ip": gw, "server_mac": rmac}]}],
                "crossvlan": [], "wan_scan": []},
        }

        # APs + customer stations
        for a in range(n_aps):
            ap_id = f"ap-{rid}-{a}"
            ap_ip = f"10.101.{si + 1}.{10 + a}"
            ap_mac = mac(0x030000 + si * 16 + a)
            devices.append({"id": ap_id, "name": f"AP{a + 1}.{code}.RVW",
                            "mac": ap_mac, "ip": ap_ip, "model": "Rocket5AC",
                            "role": "ap", "site": site, "site_id": f"site-{rid}"})
            links.append({"from": rid, "to": ap_id})
            facts["arp"].append({"ip": ap_ip, "mac": ap_mac, "interface": "eth0.101",
                                 "dynamic": True, "complete": True})

        for c in range(n_cust):
            cust_no += 1
            name = FIRST[cust_no % len(FIRST)]
            st_id = f"st-{rid}-{c}"
            st_ip = f"10.101.{si + 1}.{100 + c}"
            st_mac = mac(0x040000 + si * 256 + c)
            ap_id = f"ap-{rid}-{c % n_aps}"
            devices.append({"id": st_id, "name": f"{name} Residence",
                            "mac": st_mac, "ip": st_ip, "model": "LiteBeam5AC",
                            "role": "station", "site": site, "site_id": f"site-{rid}"})
            links.append({"from": ap_id, "to": st_id})
            facts["arp"].append({"ip": st_ip, "mac": st_mac, "interface": "eth0.101",
                                 "dynamic": True, "complete": True})
            # customer home router behind the dish, on vlan1
            hr_ip = f"{base}.{cust_base + c}"
            hr_mac = cust_mac(0x050000 + si * 256 + c)
            facts["leases"].append({"ip": hr_ip, "mac": hr_mac,
                                    "hostname": f"{name.lower()}-router",
                                    "server": f"dhcp-v1-{rid}", "status": "bound"})
            facts["arp"].append({"ip": hr_ip, "mac": hr_mac, "interface": "eth0.1",
                                 "dynamic": True, "complete": True})
            services.append({"id": 1000 + cust_no, "client_id": 500 + cust_no,
                             "name": f"{name} Residence — Ruby 50/10",
                             "ips": [hr_ip], "status": 1})

        routers.append(facts)

    by_id = {r["id"]: r for r in routers}

    # ---- Seeded violations -------------------------------------------------
    # arp-conflict: second MAC answering dr-jasper's gateway IP (poisoning)
    by_id["dr-jasper"]["arp"].append(
        {"ip": "203.0.113.129", "mac": cust_mac(0x0BAD01),
         "interface": "eth0.1", "dynamic": True, "complete": True})
    by_id["dr-jasper"]["arp"].append(
        {"ip": "203.0.113.129", "mac": mac(0x020000),
         "interface": "eth0.1", "dynamic": False, "complete": True})

    # bridge-leak on dr-garnet vlan1
    by_id["dr-garnet"]["arp"].append(
        {"ip": "192.168.1.50", "mac": cust_mac(0x0BAD02),
         "interface": "eth0.1", "dynamic": True, "complete": True})

    # dhcp-leak on dr-opal
    by_id["dr-opal"]["probes"]["dhcp_discover"][0]["offers"].append(
        {"server_ip": "10.201.3.77", "server_mac": cust_mac(0x0BAD03)})

    # cpe-vlan: the Hollis dish landed on vlan1 with a public address
    stray = {"id": "st-stray", "name": "Hollis Residence (stray dish)",
             "mac": mac(0x0A0001), "ip": "203.0.113.180", "model": "LiteBeam5AC",
             "role": "station", "site": "Jasper Butte", "site_id": "site-dr-jasper"}
    devices.append(stray)
    links.append({"from": "ap-dr-jasper-0", "to": "st-stray"})
    by_id["dr-jasper"]["arp"].append(
        {"ip": "203.0.113.180", "mac": stray["mac"], "interface": "eth0.1",
         "dynamic": True, "complete": True})

    # vlan-firewall: dr-beryl lets vlan1 reach mgmt ssh
    by_id["dr-beryl"]["probes"]["crossvlan"] = [
        {"from": "eth0.1", "to": "10.101.4.1", "port": 22, "open": True},
        {"from": "eth0.1", "to": "10.101.0.1", "port": 22, "open": False},
    ]

    # exposed-cpe: customer router on CR pool answering mgmt ports
    exposed_mac = cust_mac(0x060001)
    cr_facts["probes"]["wan_scan"] = [
        {"ip": "203.0.113.23", "mac": exposed_mac, "open_ports": [80, 8291]},
        {"ip": "203.0.113.24", "mac": cust_mac(0x060002), "open_ports": []},
    ]
    cr_facts["leases"].append({"ip": "203.0.113.23", "mac": exposed_mac,
                               "hostname": "dawes-router",
                               "server": "dhcp-v1-core", "status": "bound"})
    cr_facts["arp"].append({"ip": "203.0.113.23", "mac": exposed_mac,
                            "interface": "vlan1", "dynamic": True, "complete": True})

    # rogue-ip: active public with no lease/CRM/registry record
    cr_facts["arp"].append({"ip": "203.0.113.61", "mac": cust_mac(0x0BAD04),
                            "interface": "vlan1", "dynamic": True, "complete": True})

    # upstream noise that must NOT alarm: an "ARP conflict" on the transit
    # interface (provider's network, not ours — out of scope)
    cr_facts["arp"].append({"ip": "198.51.100.1", "mac": cust_mac(0x0C0001),
                            "interface": "ether1-transit", "dynamic": True,
                            "complete": True})
    cr_facts["arp"].append({"ip": "198.51.100.1", "mac": cust_mac(0x0C0002),
                            "interface": "ether1-transit", "dynamic": True,
                            "complete": True})

    # tidiness: a leg quietly added to garnet in space we never declared
    by_id["dr-garnet"]["interfaces"][0]["addresses"].append("192.168.77.1/24")

    snapshot = {
        "ts": "2026-08-13T00:00:00Z", "source": "file",
        "routers": routers,
        "uisp": {"devices": devices, "links": links},
        "crm": {"services": services},
    }
    os.makedirs(os.path.join(ROOT, "data"), exist_ok=True)
    out = os.path.join(ROOT, "data", "demo_snapshot.json")
    with open(out, "w") as f:
        json.dump(snapshot, f, indent=1)
    print(f"wrote {out}: {len(routers)} routers, {len(devices)} devices, "
          f"{len(services)} services")

    # The demo registry always lands in data/ (tests use it); config/ gets a
    # copy only when no real registry exists yet (fresh-clone demo mode).
    demo_reg = """\
# ★ canonical prefix registry (source of truth) — demo network
#
# Declare parent blocks only; child subnets are discovered from the routers
# and classified by the interface carrying them.
blocks:
  - prefix: 203.0.113.0/24
    kind: public
    note: primary public allocation
  - prefix: 10.201.0.0/16
    kind: private
    note: RFC1918 customer legs
  - prefix: 10.101.0.0/16
    kind: private
    note: infrastructure management
static:
  - ip: 203.0.113.5
    owner: mail relay
# Upstream/provider space — not ours, out of audit scope. (Interfaces named
# *transit*/*upstream*/*wan* are excluded automatically; list prefixes here
# for anything else.)
ignore_prefixes: []
#  - 198.51.100.0/30
"""
    demo_reg_path = os.path.join(ROOT, "data", "demo_prefixes.yaml")
    with open(demo_reg_path, "w") as f:
        f.write(demo_reg)
    print(f"wrote {demo_reg_path}")
    reg_path = os.path.join(ROOT, "config", "prefixes.yaml")
    if not os.path.exists(reg_path):
        with open(reg_path, "w") as f:
            f.write(demo_reg)
        print(f"wrote {reg_path} (demo registry — replace for live use)")


if __name__ == "__main__":
    main()
