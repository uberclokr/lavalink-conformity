"""Configuration loading.

Same layering as spectmap/regulatory (env > config/config.yaml > DEFAULTS).
Secrets (router credentials, UISP keys, API token) belong in the gitignored
config/config.yaml or environment — never in the repo.
"""
import copy
import os

import yaml

DEFAULTS = {
    "server": {
        "host": "127.0.0.1",
        "port": 8083,
    },
    "data": {
        # auto: use live sources when configured+reachable, else demo files.
        # uisp: force live. file: force snapshot files.
        "source": "auto",
        "dir": "data",
        "snapshot_file": "data/demo_snapshot.json",
        # Reuse the last collected live snapshot (data/last_snapshot.json)
        # for this long before auto re-scanning the routers. "Run audit"
        # always collects fresh regardless.
        "max_snapshot_age_s": 3600,
        # keep this many timestamped audit results in data/audits/
        "keep_audits": 30,
    },
    "uisp": {
        "url": "",           # e.g. https://uisp.example.com
        "api_key": "",       # x-auth-token
        "verify_ssl": True,
        "cache_ttl": 300,
    },
    "crm": {
        "url": "",           # e.g. https://uisp.example.com/crm
        "app_key": "",       # X-Auth-App-Key
        "verify_ssl": True,
    },
    "routers": {
        # Only UISP devices with role router/gateway whose NAME matches this
        # regex are treated as our CRs/DRs (customers' own routers also carry
        # role=router in UISP). Empty = no name filtering.
        "name_pattern": "",
        # Interfaces matching this regex carry upstream/transit networks that
        # are not ours — excluded from all checks, IPAM, and tidiness reports.
        "upstream_interfaces": "transit|upstream|wan",
        # Dedicated read-only audit account provisioned on every CR/DR.
        "username": "conformity",
        "password": "",
        "ssh_port": 22,
        "rest_port": 443,
        # RouterOS binary API (fallback when www/www-ssl REST is disabled)
        "api_port": 8728,
        "verify_ssl": False,   # RouterOS self-signed certs are the norm
        "timeout_s": 10,
        # Optional per-device overrides keyed by address:
        # overrides:
        #   "10.101.0.1": {username: audit, password: "...", kind: routeros}
        "overrides": {},
    },
    "probes": {
        # Router-driven active probes. Disabled by default; audits still run
        # from passive state (ARP/leases/interfaces) without them.
        "enabled": False,
        "wan_scan_ports": [22, 23, 80, 443, 8080, 8291, 8443],
    },
    "registry": {
        "file": "config/prefixes.yaml",
    },
}

ENV_MAP = {
    "UISP_URL": ("uisp", "url"),
    "UISP_API_KEY": ("uisp", "api_key"),
    "UISP_CRM_URL": ("crm", "url"),
    "UISP_CRM_KEY": ("crm", "app_key"),
    "CONFORMITY_ROUTER_USER": ("routers", "username"),
    "CONFORMITY_ROUTER_PASS": ("routers", "password"),
}


def _deep_merge(base: dict, overlay: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (overlay or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def load_config(path: str | None = None) -> dict:
    cfg = copy.deepcopy(DEFAULTS)
    path = path or os.path.join("config", "config.yaml")
    if os.path.exists(path):
        with open(path) as f:
            cfg = _deep_merge(cfg, yaml.safe_load(f) or {})
    for env, (sec, key) in ENV_MAP.items():
        val = os.environ.get(env)
        if val:
            cfg[sec][key] = val
    return cfg
