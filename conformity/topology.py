"""Topology — build the trunk/leaf graph from UISP links + collected facts.

Nodes: routers, switches, APs, relay dishes, and per-AP customer groups
(ordinary customer stations collapse into a group node with a count).

Structure recovery, in order of trust:
1. UISP data-links. Stations named with the infra convention (PTP1.GRT.RVW,
   JSP.RBY.RVW) are relay/backhaul dishes, kept as structural nodes — this
   preserves chains like AP3.JSP -> PTP1.GRT.RVW -> AP1.GRT.RVW that would
   otherwise vanish into a customer group.
2. Backhaul naming: "<REMOTE>.<HOME>.RVW" radios connect to REMOTE's router
   — applied only across components, never overriding a real link path.
3. Mgmt-subnet adoption: a still-isolated .RVW component is attached (dashed,
   assumed) to the site whose /24 its infra addresses live in, preferring the
   site's switch as the parent.
4. Orphan DRs hang off the first core (dashed, assumed).

Components that contain no core and no .RVW-named device are customer-owned
gear UISP happens to see — dropped entirely.
"""
import ipaddress
import re
from collections import defaultdict, deque

INFRA_AP_ROLES = {"ap", "wireless"}
STATION_ROLES = {"station"}
# CR1.RBY.RVW / DR1.JSP.RVW / PTP1.GRT.RVW / JSP.RBY.RVW / AP3.JSP.RVW ...
INFRA_NAME_RX = re.compile(r"^[A-Z]{2,4}\d*\.[A-Z0-9]{2,6}\.RVW$", re.I)
INFRA_SUFFIX_RX = re.compile(r"\.RVW$", re.I)


def _site_code(name: str) -> str | None:
    m = re.match(r"^(?:[A-Z]{2,4}\d*)\.([A-Z0-9]{2,6})\.RVW$", (name or "").upper())
    return m.group(1) if m else None


def _slash24(ip: str) -> str | None:
    try:
        return str(ipaddress.ip_interface(f"{ip}/24").network)
    except ValueError:
        return None


def build_topology(snap: dict, findings: list[dict]) -> dict:
    devices = snap.get("uisp", {}).get("devices", [])
    links = snap.get("uisp", {}).get("links", [])
    by_id = {d["id"]: d for d in devices if d.get("id")}
    router_ids = {r["id"] for r in snap["routers"]}
    facts_by_id = {r["id"]: r for r in snap["routers"]}

    nodes = []
    for d in devices:
        role = (d.get("role") or "").lower()
        base = {"id": d["id"], "name": d["name"], "ip": d.get("ip"),
                "model": d.get("model"), "site": d.get("site"), "severity": None}
        if d["id"] in router_ids:
            facts = facts_by_id[d["id"]]
            base.update(
                type=facts.get("role", "distribution"),
                reachable=facts.get("reachable", True),
                findings=sum(1 for f in findings if f.get("router") == d["id"]))
            nodes.append(base)
        elif role in INFRA_AP_ROLES:
            nodes.append({**base, "type": "ap"})
        elif role == "switch":
            nodes.append({**base, "type": "switch"})
        elif role in STATION_ROLES and INFRA_NAME_RX.match(d.get("name") or ""):
            nodes.append({**base, "type": "relay"})

    sev_order = {"crit": 2, "warn": 1, "info": 0}
    for f in findings:
        for n in nodes:
            if n["id"] == f.get("router"):
                if n["severity"] is None or sev_order.get(f["severity"], 0) > \
                        sev_order.get(n["severity"], 0):
                    n["severity"] = f["severity"]

    node_ids = {n["id"] for n in nodes}
    by_node_id = {n["id"]: n for n in nodes}
    adj = defaultdict(set)
    for l in links:
        a, b = l.get("from"), l.get("to")
        if a in node_ids and b in node_ids and a != b:
            adj[a].add(b)
            adj[b].add(a)

    def components():
        comp, comp_of = [], {}
        for n in nodes:
            if n["id"] in comp_of:
                continue
            group = {n["id"]}
            queue = deque([n["id"]])
            while queue:
                for nb in adj[queue.popleft()]:
                    if nb not in group:
                        group.add(nb)
                        queue.append(nb)
            for nid in group:
                comp_of[nid] = len(comp)
            comp.append(group)
        return comp, comp_of

    # --- 2. backhaul naming, only across components -------------------------
    site_router = {}
    for n in nodes:
        if n["type"] in ("core", "distribution"):
            m = re.match(r"^(?:CR|DR)\d*\.([A-Z0-9]+)\.", (n["name"] or "").upper())
            if m:
                site_router[m.group(1)] = n["id"]
    _, comp_of = components()
    for n in nodes:
        if n["type"] in ("core", "distribution"):
            continue
        m = re.match(r"^([A-Z0-9]+)\.([A-Z0-9]+)\.", (n["name"] or "").upper())
        if not m:
            continue
        remote, home = m.group(1), m.group(2)
        target = site_router.get(remote)
        if target and remote != home and target != n["id"] \
                and comp_of[target] != comp_of[n["id"]]:
            adj[n["id"]].add(target)
            adj[target].add(n["id"])
            _, comp_of = components()

    # --- 3. mgmt-subnet adoption of isolated .RVW components ----------------
    core_ids = [n["id"] for n in nodes if n["type"] == "core"]
    comp, comp_of = components()
    main_comps = {comp_of[c] for c in core_ids}
    main_ids = {nid for i, group in enumerate(comp) if i in main_comps
                for nid in group}

    # who owns each /24: infra-named nodes already on the main tree
    subnet_site = defaultdict(lambda: defaultdict(int))
    for nid in main_ids:
        n = by_node_id[nid]
        code, net = _site_code(n["name"]), _slash24(n.get("ip") or "")
        if code and net:
            subnet_site[net][code] += 1

    def adopt_parent(net: str, code: str):
        """Best attachment point at a site: its switch in that /24, else the
        site's router, else any infra node of that site in the /24."""
        candidates = [by_node_id[nid] for nid in main_ids
                      if _site_code(by_node_id[nid]["name"]) == code]
        in_net = [c for c in candidates if _slash24(c.get("ip") or "") == net]
        for pool in (in_net, candidates):
            for want in ("switch", "distribution", "core", "ap", "relay"):
                for c in pool:
                    if c["type"] == want:
                        return c["id"]
        return None

    assumed_links = []
    for i, group in enumerate(comp):
        if i in main_comps:
            continue
        infra = [by_node_id[nid] for nid in group
               if INFRA_SUFFIX_RX.search(by_node_id[nid]["name"] or "")]
        attached = False
        for n in sorted(infra, key=lambda x: x["name"] or ""):
            net = _slash24(n.get("ip") or "")
            if not net or net not in subnet_site:
                continue
            counts = subnet_site[net]
            code = max(counts, key=counts.get)
            if counts[code] * 2 <= sum(counts.values()):
                continue  # no clear majority — don't guess
            parent = adopt_parent(net, code)
            if parent:
                assumed_links.append((parent, n["id"]))
                attached = True
                break
        if attached:
            for parent, child in assumed_links[-1:]:
                adj[parent].add(child)
                adj[child].add(parent)

    # --- prune: no core, no .RVW name -> customer gear, ignore --------------
    comp, comp_of = components()
    keep = set()
    for group in comp:
        if any(nid in core_ids for nid in group) or \
                any(INFRA_SUFFIX_RX.search(by_node_id[nid]["name"] or "") for nid in group):
            keep.update(group)
    nodes = [n for n in nodes if n["id"] in keep]
    node_ids = {n["id"] for n in nodes}

    # --- orient into a tree -------------------------------------------------
    edges = []
    assumed_pairs = {(a, b) for a, b in assumed_links} | \
                    {(b, a) for a, b in assumed_links}
    visited = set()

    def bfs(start):
        visited.add(start)
        queue = deque([start])
        while queue:
            cur = queue.popleft()
            for nb in sorted(adj[cur]):
                if nb in node_ids and nb not in visited:
                    visited.add(nb)
                    edges.append({"from": cur, "to": nb,
                                  **({"assumed": True}
                                     if (cur, nb) in assumed_pairs else {})})
                    queue.append(nb)

    for cid in core_ids:
        if cid not in visited:
            bfs(cid)
    for n in nodes:
        if n["type"] == "distribution" and n["id"] not in visited and core_ids:
            edges.append({"from": core_ids[0], "to": n["id"], "assumed": True})
            bfs(n["id"])
    for n in nodes:
        if n["id"] not in visited:
            bfs(n["id"])

    # --- collapse ordinary stations into per-AP customer groups -------------
    stations_by_ap = defaultdict(list)
    ap_of = {}
    for l in links:
        a, b = l.get("from"), l.get("to")
        for st, ap in ((a, b), (b, a)):
            d = by_id.get(st)
            if (d and (d.get("role") or "").lower() in STATION_ROLES
                    and st not in node_ids and ap in node_ids):
                ap_of[st] = ap
    for st, ap in ap_of.items():
        stations_by_ap[ap].append(by_id[st])
    for ap, sts in stations_by_ap.items():
        gid = f"grp:{ap}"
        nodes.append({"id": gid, "name": f"{len(sts)} customers", "type": "customers",
                      "count": len(sts), "severity": None,
                      "members": [{"id": s["id"], "name": s["name"], "ip": s.get("ip"),
                                   "mac": s.get("mac")} for s in sts]})
        edges.append({"from": ap, "to": gid})

    return {"nodes": nodes, "edges": edges}
