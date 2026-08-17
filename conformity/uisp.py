"""UISP NMS client (device inventory + data links) and file-based source.

Same live-client / file-source duality as spectmap: both expose devices()
and links(), so the audit pipeline doesn't care where facts come from.
"""
import json
import time

import requests


class UispClient:
    def __init__(self, url: str, api_key: str, verify_ssl: bool = True,
                 cache_ttl: int = 300, timeout_s: int = 20):
        url = url.rstrip("/")
        if not url.endswith("/nms/api/v2.1"):
            url = url + "/nms/api/v2.1"
        self.base = url
        self.timeout_s = timeout_s
        self.cache_ttl = cache_ttl
        self._cache: dict[str, tuple[float, object]] = {}
        self.session = requests.Session()
        self.session.headers["x-auth-token"] = api_key
        self.session.verify = verify_ssl

    def _get(self, path: str):
        hit = self._cache.get(path)
        if hit and time.time() - hit[0] < self.cache_ttl:
            return hit[1]
        r = self.session.get(f"{self.base}{path}", timeout=self.timeout_s)
        r.raise_for_status()
        data = r.json()
        self._cache[path] = (time.time(), data)
        return data

    def devices(self) -> list[dict]:
        """Normalized inventory: id, name, mac, ip, model, role, site, parent."""
        out = []
        for d in self._get("/devices"):
            ident = d.get("identification") or {}
            ip = (d.get("ipAddress") or "").split("/")[0]
            out.append({
                "id": ident.get("id"),
                "name": ident.get("name"),
                "mac": (ident.get("mac") or "").lower(),
                "ip": ip,
                "model": ident.get("model"),
                "role": ident.get("role"),          # router / ap / station / ...
                "site": ((ident.get("site") or {}).get("name")),
                "site_id": ((ident.get("site") or {}).get("id")),
            })
        return out

    def links(self) -> list[dict]:
        """Wireless/wired data links between device ids (best effort)."""
        try:
            raw = self._get("/data-links")
        except requests.RequestException:
            return []
        out = []
        for l in raw:
            frm = ((l.get("from") or {}).get("device") or {}).get("identification") or {}
            to = ((l.get("to") or {}).get("device") or {}).get("identification") or {}
            if frm.get("id") and to.get("id"):
                out.append({"from": frm["id"], "to": to["id"]})
        return out


class FileSource:
    """Reads the same shapes from a snapshot JSON (demo mode / archived runs)."""

    def __init__(self, path: str):
        with open(path) as f:
            self._snap = json.load(f)

    def devices(self) -> list[dict]:
        return self._snap.get("uisp", {}).get("devices", [])

    def links(self) -> list[dict]:
        return self._snap.get("uisp", {}).get("links", [])

    def snapshot(self) -> dict:
        return self._snap
