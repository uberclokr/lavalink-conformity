"""UISP CRM (UCRM) client — read-only mapping of service IPs to customers.

Used to explain observed addresses: an active lease that matches neither the
registry, UISP inventory, nor an active CRM service is a rogue candidate.
"""
import requests


class CrmClient:
    def __init__(self, url: str, app_key: str, verify_ssl: bool = True,
                 timeout_s: int = 20):
        self.base = url.rstrip("/") + "/api/v1.0"
        self.timeout_s = timeout_s
        self.session = requests.Session()
        self.session.headers["X-Auth-App-Key"] = app_key
        self.session.verify = verify_ssl

    def services(self) -> list[dict]:
        """Active services with any IPs UCRM knows for them."""
        r = self.session.get(f"{self.base}/clients/services",
                             params={"statuses[]": 1}, timeout=self.timeout_s)
        r.raise_for_status()
        out = []
        for s in r.json():
            out.append({
                "id": s.get("id"),
                "client_id": s.get("clientId"),
                "name": s.get("name"),
                "ips": [ip for ip in (s.get("ipRanges") or [])],
                "status": s.get("status"),
            })
        return out
