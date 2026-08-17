"""EdgeOS / UISP-router collector over SSH.

UISP routers (EdgeRouter lineage) have no useful REST surface for this, so we
run the standard operational commands and parse text. Commands are read-only.
"""
import re

import paramiko


class EdgeOsCollector:
    kind = "edgeos"

    def __init__(self, device: dict, creds: dict):
        self.device = device
        self.creds = creds

    def _run(self, client: paramiko.SSHClient, cmd: str) -> str:
        _, out, _ = client.exec_command(cmd, timeout=self.creds["timeout_s"])
        return out.read().decode(errors="replace")

    def collect(self) -> dict:
        facts = {
            "id": self.device["id"], "name": self.device["name"],
            "address": self.device["ip"], "kind": self.kind,
            "role": self.device.get("conformity_role", "distribution"),
            "reachable": True, "error": None,
            "interfaces": [], "arp": [], "dhcp_servers": [], "leases": [],
            "probes": {},
        }
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                self.device["ip"], port=self.creds["ssh_port"],
                username=self.creds["username"], password=self.creds["password"],
                timeout=self.creds["timeout_s"], look_for_keys=False)
            facts["identity"] = self._run(client, "hostname").strip()
            facts["version"] = self._version(client)
            facts["interfaces"] = self._interfaces(client)
            facts["arp"] = self._arp(client)
            facts["dhcp_servers"], facts["leases"] = self._dhcp(client)
            if not facts["interfaces"]:
                # SSH accepted but our EdgeOS commands parsed nothing — a
                # live router always has addressed interfaces, so this is
                # almost certainly the wrong collector kind (e.g. RouterOS
                # accepting SSH). Fail loudly instead of returning garbage.
                facts["reachable"] = False
                facts["error"] = ("connected but parsed no interfaces — "
                                  "wrong collector kind? (set routers."
                                  "overrides.<ip>.kind)")
        except (paramiko.SSHException, OSError) as e:
            facts["reachable"] = False
            facts["error"] = str(e)
        finally:
            client.close()
        return facts

    def _version(self, client) -> str:
        txt = self._run(client, "cat /etc/version 2>/dev/null || show version")
        m = re.search(r"[vV]ersion:?\s*(\S+)", txt)
        return m.group(1) if m else txt.strip().splitlines()[0] if txt.strip() else ""

    def _interfaces(self, client) -> list[dict]:
        txt = self._run(client, "ip -o addr show")
        by_name: dict[str, dict] = {}
        for line in txt.splitlines():
            m = re.match(r"\d+:\s+(\S+?)(?:@(\S+))?\s+inet\s+(\S+)", line)
            if not m:
                continue
            name, parent, cidr = m.group(1), m.group(2), m.group(3)
            vm = re.search(r"\.(\d+)$", name)
            e = by_name.setdefault(name, {
                "name": name, "kind": "vlan" if vm else "ether",
                "vlan_id": int(vm.group(1)) if vm else None,
                "parent": parent, "addresses": [],
            })
            e["addresses"].append(cidr)
        return list(by_name.values())

    def _arp(self, client) -> list[dict]:
        txt = self._run(client, "ip -4 neigh show")
        out = []
        for line in txt.splitlines():
            m = re.match(r"(\S+)\s+dev\s+(\S+)(?:\s+lladdr\s+(\S+))?\s+(\S+)", line)
            if m:
                out.append({
                    "ip": m.group(1), "mac": (m.group(3) or "").lower(),
                    "interface": m.group(2), "dynamic": True,
                    "complete": m.group(4) not in ("FAILED", "INCOMPLETE"),
                })
        return out

    def _dhcp(self, client) -> tuple[list[dict], list[dict]]:
        servers = []
        conf = self._run(client, "cat /opt/vyatta/etc/config/config.boot 2>/dev/null")
        for m in re.finditer(
                r"shared-network-name\s+(\S+)\s*{(.*?)^\s{8}}", conf,
                re.S | re.M):
            name, body = m.group(1), m.group(2)
            rng = re.search(r"start\s+(\S+)\s*{\s*stop\s+(\S+)", body)
            servers.append({
                "name": name, "interface": "",
                "pool": f"{rng.group(1)}-{rng.group(2)}" if rng else "",
            })
        leases = []
        txt = self._run(
            client,
            "cat /var/run/dnsmasq*.leases /var/lib/misc/dnsmasq*.leases 2>/dev/null")
        for line in txt.splitlines():
            parts = line.split()
            if len(parts) >= 4:
                leases.append({
                    "ip": parts[2], "mac": parts[1].lower(),
                    "hostname": parts[3] if parts[3] != "*" else "",
                    "server": "", "status": "bound",
                })
        return servers, leases
