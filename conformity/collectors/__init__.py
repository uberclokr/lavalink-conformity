"""Router collectors.

Every collector returns the same RouterFacts dict so the audit pipeline is
vendor-blind:

    {
      "id": str, "name": str, "address": str, "kind": "routeros"|"edgeos",
      "role": "core"|"distribution", "identity": str, "version": str,
      "reachable": bool, "error": str|None,
      "interfaces": [{"name", "kind", "vlan_id", "addresses": [cidr], "parent"}],
      "arp":        [{"ip", "mac", "interface", "dynamic", "complete"}],
      "dhcp_servers": [{"name", "interface", "pool"}],
      "leases":     [{"ip", "mac", "hostname", "server", "status"}],
      "probes":     {"dhcp_discover": [...], "crossvlan": [...], "wan_scan": [...]},
    }

detect_kind() decides which adapter fits an address: RouterOS answers its
REST API, UISP/EdgeOS boxes get SSH. Config overrides win.
"""
import socket

import requests

from .routeros import RouterOsCollector
from .edgeos import EdgeOsCollector


def detect_kind(address: str, rcfg: dict, model: str = "") -> str:
    override = (rcfg.get("overrides") or {}).get(address) or {}
    if override.get("kind"):
        return override["kind"]
    # UISP's own inventory is the cheapest reliable hint: UISP-R / UISP-Console
    # / EdgeRouter are all the SSH family.
    m = (model or "").upper()
    if m.startswith("UISP") or "EDGE" in m or m.startswith("ER-"):
        return "edgeos"
    # RouterOS v7 exposes /rest. A 401 auth challenge proves RouterOS; a 200
    # must actually be JSON — UISP-Console web UIs answer 200 text/html on
    # every path, which is not RouterOS.
    try:
        r = requests.get(
            f"https://{address}:{rcfg.get('rest_port', 443)}/rest/system/identity",
            timeout=rcfg.get("timeout_s", 10), verify=rcfg.get("verify_ssl", False))
        if r.status_code == 401:
            return "routeros"
        if r.status_code == 200 and "json" in r.headers.get("content-type", ""):
            return "routeros"
    except requests.RequestException:
        pass
    # Hardened cores often disable the web services but keep the binary API
    # service running — an open 8728/8729 is a strong RouterOS signal.
    for port in (rcfg.get("api_port", 8728), 8729):
        try:
            with socket.create_connection((address, port),
                                          timeout=rcfg.get("timeout_s", 10)):
                return "routeros"
        except OSError:
            continue
    return "edgeos"


def make_collector(device: dict, rcfg: dict):
    address = device["ip"]
    override = (rcfg.get("overrides") or {}).get(address) or {}
    # An 'address' override collects via a different IP than UISP reports —
    # e.g. a core whose API only answers on its mgmt-side address.
    if override.get("address"):
        address = override["address"]
        device = {**device, "ip": address}
    creds = {
        "username": override.get("username", rcfg["username"]),
        "password": override.get("password", rcfg["password"]),
        "ssh_port": override.get("ssh_port", rcfg["ssh_port"]),
        "rest_port": override.get("rest_port", rcfg["rest_port"]),
        "api_port": override.get("api_port", rcfg.get("api_port", 8728)),
        "verify_ssl": override.get("verify_ssl", rcfg["verify_ssl"]),
        "timeout_s": override.get("timeout_s", rcfg["timeout_s"]),
    }
    # An explicit kind override wins outright — detect_kind keys its own
    # override lookup by the (possibly redirected) address, which would
    # miss an override keyed by the UISP-reported one.
    kind = override.get("kind") or detect_kind(address, rcfg,
                                               device.get("model") or "")
    cls = RouterOsCollector if kind == "routeros" else EdgeOsCollector
    return cls(device, creds)
