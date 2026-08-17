"""MikroTik RouterOS collector.

Tries the v7 REST API first (www-ssl), then falls back to the classic
binary API on 8728 — hardened cores often run with the web services
disabled but the API service on. Both surfaces return the same field
names; the binary API just types values (bools/ints) where REST returns
strings, so normalization handles either.
"""
import requests

try:
    import librouteros
except ImportError:  # binary-API fallback unavailable; REST still works
    librouteros = None


def _b(v) -> bool:
    return v is True or v == "true"


class RouterOsCollector:
    kind = "routeros"

    def __init__(self, device: dict, creds: dict):
        self.device = device
        self.creds = creds
        self.base = f"https://{device['ip']}:{creds['rest_port']}/rest"
        self.timeout_s = creds["timeout_s"]
        self.session = requests.Session()
        self.session.auth = (creds["username"], creds["password"])
        self.session.verify = creds["verify_ssl"]
        self._api = None

    # ---- transports ------------------------------------------------------
    def _rest(self, *path) -> list[dict]:
        r = self.session.get(self.base + "/" + "/".join(path),
                             timeout=self.timeout_s)
        r.raise_for_status()
        data = r.json()
        return data if isinstance(data, list) else [data]

    def _binapi(self, *path) -> list[dict]:
        if self._api is None:
            self._api = librouteros.connect(
                host=self.device["ip"],
                username=self.creds["username"],
                password=self.creds["password"],
                port=self.creds.get("api_port", 8728),
                timeout=self.timeout_s)
        return [dict(row) for row in self._api.path(*path)]

    # ---- collection ------------------------------------------------------
    def collect(self) -> dict:
        facts = {
            "id": self.device["id"], "name": self.device["name"],
            "address": self.device["ip"], "kind": self.kind,
            "role": self.device.get("conformity_role", "core"),
            "reachable": True, "error": None,
            "interfaces": [], "arp": [], "dhcp_servers": [], "leases": [],
            "probes": {},
        }
        transports = [("rest", self._rest)]
        if librouteros is not None:
            transports.append(("api", self._binapi))
        errors = []
        try:
            for name, fetch in transports:
                try:
                    self._fill(facts, fetch)
                    facts["transport"] = name
                    return facts
                except Exception as e:
                    errors.append(f"{name}: {e}")
        finally:
            if self._api is not None:
                try:
                    self._api.close()
                except Exception:
                    pass
                self._api = None
        facts["reachable"] = False
        facts["error"] = " | ".join(errors) or "no transport available"
        return facts

    def _fill(self, facts: dict, fetch) -> None:
        facts["identity"] = fetch("system", "identity")[0].get("name", "")
        facts["version"] = str(fetch("system", "resource")[0].get("version", ""))

        vlans = {v["name"]: v for v in fetch("interface", "vlan")}
        addrs: dict[str, list[str]] = {}
        for a in fetch("ip", "address"):
            addrs.setdefault(a["interface"], []).append(a["address"])
        interfaces = []
        for itf in fetch("interface"):
            name = itf["name"]
            vlan = vlans.get(name)
            interfaces.append({
                "name": name,
                "kind": itf.get("type", ""),
                "vlan_id": int(vlan["vlan-id"]) if vlan else None,
                "parent": vlan.get("interface") if vlan else None,
                "addresses": addrs.get(name, []),
            })
        facts["interfaces"] = interfaces

        facts["arp"] = [{
            "ip": a.get("address"),
            "mac": str(a.get("mac-address") or "").lower(),
            "interface": a.get("interface"),
            "dynamic": _b(a.get("dynamic")),
            "complete": _b(a.get("complete", "true")),
        } for a in fetch("ip", "arp") if a.get("address")]

        pools = {p["name"]: str(p.get("ranges", "")) for p in fetch("ip", "pool")}
        facts["dhcp_servers"] = [{
            "name": s["name"], "interface": s.get("interface"),
            "pool": pools.get(s.get("address-pool", ""), ""),
        } for s in fetch("ip", "dhcp-server")]
        facts["leases"] = [{
            "ip": l.get("address"),
            "mac": str(l.get("mac-address") or "").lower(),
            "hostname": l.get("host-name", ""),
            "server": l.get("server", ""),
            "status": l.get("status", ""),
        } for l in fetch("ip", "dhcp-server", "lease")]
