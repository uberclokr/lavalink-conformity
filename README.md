# Lavalink Conformity 🔎

Network conformity auditor for a small WISP — topology, automatic IPAM,
and light security awareness in one place. Part of the internal ops-portal
family (lavalink-spectmap, lavalink-regulatory): same Flask + vanilla-JS
stack, same dark theme, no build step, no database.

The app **never writes to the network**. Every finding ships with a
paste-ready remediation proposal (RouterOS/EdgeOS commands) that a human
reviews and applies.

![topology view](docs/img/conformity-topo.png)
![address map](docs/img/conformity-ipam.png)

## What it checks

| check | severity | what it catches |
|---|---|---|
| `dup-subnet` | crit | two routers serving the same/overlapping customer subnet (the shared vlan101 mgmt L2 is exempt) |
| `arp-conflict` | warn/crit | one IP answered by multiple MACs — duplicate host or ARP poisoning; crit when it's a gateway address |
| `bridge-leak` | warn | customer RFC1918 space ARPing upstream on vlan1 (bridged CPE that should be routing/NAT) |
| `dhcp-leak` | crit | anything that isn't a CR/DR answering DHCP on a segment |
| `cpe-vlan` | warn | infrastructure (dishes/APs) outside vlan101 mgmt space where customers could reach it |
| `vlan-firewall` | crit | vlan1 → vlan101 reachability (customers touching infrastructure) |
| `exposed-cpe` | warn | customer routers on public IPs answering mgmt ports on the WAN — proposal relocates them to RFC1918 |
| `rogue-ip` | crit | active addresses in our public pools that no CRM service, lease, registry entry, or UISP device explains — old customers still siphoning service |

## Address model — declare blocks, discover subnets

The IPAM has two levels, mirroring how address space is actually held:

**Blocks** are the parent prefixes you own, declared by hand in
`config/prefixes.yaml` — an RIR allocation, an upstream assignment, or the
RFC1918 parent your network is carved from. Nothing is "ours" unless it
falls inside a block.

**Subnets** are the prefixes physically configured on router interfaces.
These are *discovered, never hand-maintained*: every configured prefix is
placed inside its parent block and classified by the interface carrying it —
`vlan101 → mgmt`, `vlan1 → customer`, `/30-/31 → link`, `/32 → loopback`,
otherwise `lan`. Pin one under `subnets:` only to override a classification.

```yaml
blocks:
  - prefix: 203.0.113.0/24      # declared: what we own
    kind: public
  - prefix: 10.101.0.0/16
    kind: private
subnets:                        # optional overrides for discovered children
  - prefix: 10.201.3.0/24
    kind: customer
```

Each block reports **allocation** (how much of it is carved into configured
subnets); each child reports **host utilization** and free addresses for
assignment. A configured subnet that falls outside every block is surfaced
in the Health tab, where one click declares it as a block or blocklists it.

**Out of scope by design**: upstream/transit networks are not ours and never
alarm — interfaces matching `routers.upstream_interfaces` (default
`transit|upstream|wan`) and any `ignore_prefixes` listed in the registry are
excluded from every check, the IPAM, and tidiness reports.

**Topology link inference**: UISP data-links rarely carry inter-site
backhauls, so the site naming convention fills the gap — a radio named
`JSP.RBY.RVW` (the RBY-side dish pointing at JSP) links its subtree to
`DR1.JSP.RVW`. A DR that still can't be placed hangs off the core on a
dashed *assumed* uplink rather than floating disconnected.

## Data flow

```
UISP NMS (inventory, links)  ─┐
UISP CRM (service IPs)       ─┤
CR  · RouterOS REST API      ─┼─►  NetworkSnapshot ──► audit ──► findings
DRs · UISP routers via SSH   ─┘         │                        + IPAM
                                        │                        + topology
config/prefixes.yaml  ★ canonical intended allocations (diffed against)
```

Router kind is auto-detected per address (RouterOS REST answers → RouterOS;
otherwise SSH/EdgeOS), overridable in `routers.overrides`. Active probes
(DHCP discover, cross-VLAN reachability, WAN scans) run **through the
routers themselves** so every leg is tested from the vantage that matters;
they're off by default (`probes.enabled`) and all passive checks work
without them.

## Quick start (demo mode)

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python tools/make_demo_data.py     # fictional Ruby Valley network
.venv/bin/python run.py                      # http://127.0.0.1:8083
```

The demo seeds exactly one violation of every check. Tests assert that —
one finding per check, no false positives:

```bash
.venv/bin/python -m pytest
```

## Live mode

1. Copy `config/config_example.yaml` → `config/config.yaml`, fill in UISP
   URL/key (and CRM key for customer attribution).
2. Provision a read-only `conformity` account on every CR/DR; put its
   credentials in `config.yaml` or the env.
3. Declare your intended allocations in `config/prefixes.yaml` — or draft it
   from discovery: `curl localhost:8083/api/registry/draft > config/prefixes.yaml`
   and prune.
4. `python run.py`. "Run audit" collects live, archives a timestamped result
   under `data/audits/`, and reports new/resolved findings vs the last run.

## Security model

Built for a single-operator ops network where the VPN is the boundary: the
service binds to `127.0.0.1` by default and is meant to sit on a trusted
management LAN reachable only over WireGuard. It is strictly read-only
against the network (credentials should be a read-only account), and the
API is unauthenticated by design. Do not expose it to the internet.

## API

All endpoints live under `/api/`, unauthenticated (see Security model).

- `GET /api/status` — source mode, registry state, probe state
- `GET /api/audit` — snapshot + findings + pools + topology (cached 60 s; `?refresh=1`)
- `POST /api/audit/run` — collect fresh, archive, diff vs previous run
- `GET /api/registry/draft` — prefixes.yaml drafted from discovery
- `GET|POST /api/acks` — acknowledge/unacknowledge a finding id

## Layout

```
run.py                     entry point (--config/--host/--port/--debug)
conformity/
  config.py                DEFAULTS ► config/config.yaml ► env
  registry.py              prefixes.yaml loader + discovery drafting
  uisp.py / crm.py         UISP NMS + CRM clients (and FileSource for demo)
  collectors/              vendor adapters → one RouterFacts shape
    routeros.py            MikroTik REST API
    edgeos.py              UISP/EdgeOS over SSH
  collect.py               live-or-file snapshot resolution
  checks.py                the eight checks (each yields findings)
  ipam.py                  pool classification + utilization + grants
  topology.py              trunk/leaf graph, stations collapsed per AP
  audit.py                 pipeline, archives, run-to-run diffing
  server.py                Flask app + API
static/                    vanilla JS UI — SVG topology, address-map grid
tools/make_demo_data.py    deterministic Ruby Valley demo network
```
