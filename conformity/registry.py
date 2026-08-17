"""Prefix registry — ★ canonical source of truth for address space.

Two levels, mirroring how an ISP actually holds address space:

  blocks    Parent prefixes we own, declared BY HAND. The authority on what
            is ours: an RIR allocation, an upstream assignment, or the
            private parent our whole network is carved out of. Nothing is
            "ours" unless it falls inside a block.

  subnets   The child prefixes physically configured on router interfaces.
            These are DISCOVERED, never hand-maintained — they are whatever
            the routers actually say. The optional `subnets:` section only
            carries overrides (pin a kind, add a note) for discovered ones.

Loaded from config/prefixes.yaml:

    blocks:
      - prefix: 203.0.113.0/24
        kind: public                 # public | private
        note: primary allocation
      - prefix: 10.101.0.0/16
        kind: private

    subnets:                         # optional overrides only
      - prefix: 10.201.3.0/24
        kind: customer
        note: NAT'd customer pool at Opal Flats

    static:                          # intentional fixed host assignments
      - ip: 203.0.113.5
        owner: mail relay

    ignore_prefixes: [198.51.100.0/30]
    ignore_interfaces: "docker0|br-unms"   # regex; container bridges etc.
"""
import ipaddress
import os
import re

import yaml

# Child-subnet classes, derived from the interface a prefix was found on.
KIND_MGMT = "mgmt"
KIND_CUSTOMER = "customer"
KIND_LINK = "link"
KIND_LOOPBACK = "loopback"
KIND_LAN = "lan"

DEFAULT_IGNORE_INTERFACES = r"docker|br-unms|veth|virbr|tun\d|wg\d"


def classify_subnet(net, iface: dict) -> str:
    """Classify a discovered subnet by the interface carrying it."""
    name = (iface.get("name") or "").lower()
    vlan = iface.get("vlan_id")
    if vlan == 101 or name.endswith(".101") or "mgmt" in name:
        return KIND_MGMT
    if net.prefixlen == 32:
        return KIND_LOOPBACK
    if net.prefixlen >= 30:
        return KIND_LINK
    if vlan == 1 or name.endswith(".1"):
        return KIND_CUSTOMER
    return KIND_LAN


class Registry:
    def __init__(self, raw: dict | None):
        raw = raw or {}
        self.raw = raw
        self.blocks = [self._net(b) for b in raw.get("blocks", [])]
        # Legacy flat sections still load as blocks so old files keep working.
        for legacy, kind in (("public_pools", "public"),
                             ("private_pools", "private"),
                             ("mgmt_prefixes", "private")):
            for entry in raw.get(legacy, []) or []:
                self.blocks.append(self._net({**entry, "kind": kind,
                                              "legacy": True}))
        self.overrides = {}
        for s in raw.get("subnets", []) or []:
            self.overrides[str(ipaddress.ip_network(s["prefix"],
                                                    strict=False))] = s
        self.static = {s["ip"]: s for s in raw.get("static", [])}
        self.ignore_prefixes = [
            self._net(p if isinstance(p, dict) else {"prefix": p})
            for p in raw.get("ignore_prefixes", []) or []]
        # Display-only: prefixes kept out of the address map (e.g. a loopback
        # already visible inside its LAN subnet). Audits still see them.
        self.hidden = {str(ipaddress.ip_network(str(p).split("#")[0].strip(),
                                                strict=False))
                       for p in raw.get("hidden", []) or []}
        self.ignore_interfaces = re.compile(
            raw.get("ignore_interfaces") or DEFAULT_IGNORE_INTERFACES, re.I)

    @staticmethod
    def _net(entry: dict) -> dict:
        e = dict(entry)
        e["net"] = ipaddress.ip_network(entry["prefix"], strict=False)
        e.setdefault("kind", "public" if not e["net"].is_private else "private")
        return e

    @property
    def empty(self) -> bool:
        return not self.blocks

    def block_for(self, ip_or_net) -> dict | None:
        """The declared block containing this address or network."""
        try:
            if isinstance(ip_or_net, str) and "/" not in ip_or_net:
                target = ipaddress.ip_address(ip_or_net)
                return next((b for b in self.blocks if target in b["net"]), None)
            net = (ip_or_net if not isinstance(ip_or_net, str)
                   else ipaddress.ip_network(ip_or_net, strict=False))
        except ValueError:
            return None
        return next((b for b in self.blocks
                     if net.subnet_of(b["net"]) or net == b["net"]), None)

    def is_ours(self, ip: str) -> bool:
        return self.block_for(ip) is not None

    def set_mgmt_networks(self, nets) -> None:
        """Record which discovered subnets are management space. Mgmt-ness
        comes from the interfaces (vlan101), so the audit pass computes it
        and hands it back here for the checks to use."""
        self._mgmt_nets = list(nets)

    def in_mgmt(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n for n in getattr(self, "_mgmt_nets", ()))

    def is_ignored(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in p["net"] for p in self.ignore_prefixes)

    def net_ignored(self, net) -> bool:
        return any(net.subnet_of(p["net"]) or net == p["net"]
                   for p in self.ignore_prefixes)

    def iface_ignored(self, name: str) -> bool:
        return bool(self.ignore_interfaces.search(name or ""))

    def is_hidden(self, prefix: str) -> bool:
        return str(prefix) in self.hidden


def load_registry(path: str) -> Registry:
    if not os.path.exists(path):
        return Registry(None)
    with open(path) as f:
        return Registry(yaml.safe_load(f) or {})


SECTIONS = ("blocks", "subnets", "ignore_prefixes", "hidden",
            "public_pools", "private_pools", "mgmt_prefixes")


def append_entry(path: str, section: str, entry_lines: list[str]) -> None:
    """Insert a list entry into one top-level section of prefixes.yaml by
    text surgery, so hand-written comments elsewhere survive (yaml.dump
    would destroy them). Handles `section: []`, a populated section, and a
    missing section."""
    if section not in SECTIONS:
        raise ValueError(f"unknown section {section!r}")
    text = ""
    if os.path.exists(path):
        with open(path) as f:
            text = f.read()
    block = "\n".join(entry_lines)
    empty_rx = re.compile(rf"^{section}:\s*\[\]\s*$", re.M)
    open_rx = re.compile(rf"^{section}:\s*$", re.M)
    if empty_rx.search(text):
        text = empty_rx.sub(f"{section}:\n{block}", text, count=1)
    elif open_rx.search(text):
        m = open_rx.search(text)
        text = text[:m.end()] + "\n" + block + text[m.end():]
    else:
        text = (text.rstrip("\n") + f"\n\n{section}:\n{block}\n") if text \
            else f"{section}:\n{block}\n"
    with open(path, "w") as f:
        f.write(text if text.endswith("\n") else text + "\n")


def remove_list_entry(path: str, section: str, value: str) -> bool:
    """Drop a plain scalar entry (e.g. `  - 10.101.0.1/32  # note`) from a
    section, leaving surrounding comments untouched. Returns True if a line
    was removed."""
    if section not in SECTIONS or not os.path.exists(path):
        return False
    with open(path) as f:
        lines = f.readlines()
    out, in_section, removed = [], False, False
    entry_rx = re.compile(rf"^\s*-\s*{re.escape(value)}\s*(#.*)?$")
    for line in lines:
        if re.match(rf"^{section}:\s*$", line):
            in_section = True
            out.append(line)
            continue
        if in_section:
            if re.match(r"^\S", line):        # next top-level key
                in_section = False
            elif entry_rx.match(line):
                removed = True
                continue
        out.append(line)
    if removed:
        with open(path, "w") as f:
            f.writelines(out)
    return removed


def draft_from_snapshot(snapshot: dict) -> dict:
    """Suggest parent blocks by aggregating what discovery found. Public
    space is left at the observed prefix (you must declare the real
    allocation); private space collapses to its RFC1918 parent."""
    blocks, seen = [], set()
    for r in snapshot.get("routers", []):
        for itf in r.get("interfaces", []):
            for cidr in itf.get("addresses", []):
                try:
                    net = ipaddress.ip_interface(cidr).network
                except ValueError:
                    continue
                if str(net.network_address).startswith("127."):
                    continue
                if net.is_private:
                    # widen to the enclosing private aggregate (e.g. the
                    # RFC1918 parent): keep supernetting while still private
                    parent = net
                    while parent.prefixlen > 0 and parent.supernet().is_private:
                        parent = parent.supernet()
                    key, kind = str(parent), "private"
                else:
                    key, kind = str(net), "public"
                if key in seen:
                    continue
                seen.add(key)
                blocks.append({"prefix": key, "kind": kind,
                               "note": f"seen on {r['name']}:{itf['name']}"})
    return {"blocks": blocks, "subnets": [], "static": []}
