"""Flask app — serves the UI and the JSON API.

No authentication, matching the sibling tools. Built for a single-operator
trusted ops network where the VPN is the boundary: it binds to 127.0.0.1 by
default and must not be exposed to the internet.
"""
import ipaddress
import json
import os
import threading
import time

import yaml
from flask import Flask, jsonify, request, send_from_directory

from . import audit as audit_mod
from . import collect
from .config import load_config
from .registry import (append_entry, draft_from_snapshot, load_registry,
                       remove_list_entry)

# What /api/registry/add can create: a declared parent block, or blocklist.
KIND_SECTIONS = {"public": "blocks", "private": "blocks",
                 "ignore": "ignore_prefixes"}

STATIC_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")


def create_app(config_path: str | None = None) -> Flask:
    cfg = load_config(config_path)
    app = Flask(__name__, static_folder=None)
    app.config["CONFORMITY"] = cfg

    cache = {"result": None, "snap": None, "ts": 0.0, "diff": None}
    lock = threading.Lock()

    def _acks_path() -> str:
        return os.path.join(cfg["data"]["dir"], "acks.json")

    def _load_acks() -> dict:
        try:
            with open(_acks_path()) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _run_audit(refresh: bool) -> dict:
        with lock:
            fresh = cache["result"] and (time.time() - cache["ts"] < 60)
            if fresh and not refresh:
                return cache["result"]
            snap = collect.get_snapshot(cfg, refresh=refresh)
            reg = load_registry(cfg["registry"]["file"])
            result = audit_mod.run(snap, reg, cfg)
            result["acks"] = _load_acks()
            cache.update(result=result, snap=snap, ts=time.time())
            return result

    @app.route("/")
    def index():
        return send_from_directory(STATIC_DIR, "index.html")

    @app.route("/static/<path:path>")
    def static_files(path):
        return send_from_directory(STATIC_DIR, path)

    @app.route("/api/status")
    def status():
        reg = load_registry(cfg["registry"]["file"])
        return jsonify({
            "app": "lavalink-conformity",
            "source": "live" if (cfg["data"]["source"] != "file"
                                 and collect.live_available(cfg)) else "file",
            "registry_file": cfg["registry"]["file"],
            "registry_empty": reg.empty,
            "probes_enabled": cfg["probes"]["enabled"],
        })

    @app.route("/api/audit")
    def get_audit():
        refresh = request.args.get("refresh") == "1"
        try:
            return jsonify(_run_audit(refresh))
        except FileNotFoundError:
            return jsonify({
                "error": "no data source",
                "hint": "configure uisp.* in config/config.yaml or run "
                        "tools/make_demo_data.py for the demo network"}), 503

    @app.route("/api/audit/run", methods=["POST"])
    def run_audit():
        result = _run_audit(refresh=True)
        diff = audit_mod.diff_previous(result, cfg["data"]["dir"])
        audit_mod.save_audit(result, cfg["data"]["dir"], cfg["data"]["keep_audits"])
        result = dict(result)
        result["diff"] = diff
        return jsonify(result)

    @app.route("/api/router/<rid>/recollect", methods=["POST"])
    def recollect_router(rid):
        """Retry collection for one router and recompute the audit — the
        other routers keep their cached facts."""
        with lock:
            snap = cache["snap"]
            if snap is None:
                snap = collect.get_snapshot(cfg)
            device = next((d for d in snap.get("uisp", {}).get("devices", [])
                           if d.get("id") == rid), None)
            if not device or not device.get("ip"):
                return jsonify({"error": "unknown router id"}), 404
            facts = collect.collect_router(cfg, device)
            snap = dict(snap)
            routers = [r for r in snap["routers"] if r["id"] != rid]
            routers.append(facts)
            snap["routers"] = routers
            if snap.get("source") == "live":
                collect.save_snapshot(cfg, snap)
            reg = load_registry(cfg["registry"]["file"])
            result = audit_mod.run(snap, reg, cfg)
            result["acks"] = _load_acks()
            cache.update(result=result, snap=snap, ts=time.time())
            return jsonify({"router": device.get("name"),
                            "reachable": facts.get("reachable", False),
                            "error": facts.get("error"),
                            "audit": result})

    @app.route("/api/registry/add", methods=["POST"])
    def registry_add():
        """Promote an observed (unregistered) subnet into the registry.
        Appends to config/prefixes.yaml preserving comments, then recomputes
        the audit against the cached snapshot."""
        body = request.get_json(force=True) or {}
        kind = body.get("kind", "")
        section = KIND_SECTIONS.get(kind)
        if not section:
            return jsonify({"error": f"kind must be one of {sorted(KIND_SECTIONS)}"}), 400
        try:
            net = ipaddress.ip_network(body.get("prefix", ""), strict=False)
        except ValueError as e:
            return jsonify({"error": f"bad prefix: {e}"}), 400
        with lock:
            reg = load_registry(cfg["registry"]["file"])
            covered = reg.net_ignored(net) or reg.block_for(net) is not None
            if covered:
                return jsonify({"error": f"{net} is already covered by the registry"}), 409

            snap = cache["snap"] or collect.get_snapshot(cfg)
            where = body.get("where") or ""
            note = (body.get("note") or f"declared from discovery "
                    f"{time.strftime('%Y-%m-%d')}"
                    + (f" ({where})" if where else ""))
            note = note.replace('"', "'").replace("\n", " ")[:120]
            if section == "ignore_prefixes":
                lines = [f"  - {net}  # {note}"]
            else:
                lines = [f"  - prefix: {net}",
                         f"    kind: {kind}",
                         f'    note: "{note}"']
            append_entry(cfg["registry"]["file"], section, lines)

            reg = load_registry(cfg["registry"]["file"])
            result = audit_mod.run(snap, reg, cfg)
            result["acks"] = _load_acks()
            cache.update(result=result, snap=snap, ts=time.time())
            return jsonify({"registered": str(net), "kind": kind,
                            "audit": result})

    @app.route("/api/registry/hide", methods=["POST"])
    def registry_hide():
        """Hide (or unhide) a prefix in the address map. Display only — the
        audit still sees it; it just stops cluttering the map."""
        body = request.get_json(force=True) or {}
        try:
            net = ipaddress.ip_network(body.get("prefix", ""), strict=False)
        except ValueError as e:
            return jsonify({"error": f"bad prefix: {e}"}), 400
        hide = body.get("hidden", True)
        path = cfg["registry"]["file"]
        with lock:
            if hide:
                reg = load_registry(path)
                if not reg.is_hidden(str(net)):
                    note = (body.get("note") or "hidden from the map "
                            f"{time.strftime('%Y-%m-%d')}")
                    note = note.replace("\n", " ")[:80]
                    append_entry(path, "hidden", [f"  - {net}  # {note}"])
            else:
                remove_list_entry(path, "hidden", str(net))
            snap = cache["snap"] or collect.get_snapshot(cfg)
            reg = load_registry(path)
            result = audit_mod.run(snap, reg, cfg)
            result["acks"] = _load_acks()
            cache.update(result=result, snap=snap, ts=time.time())
            return jsonify({"prefix": str(net), "hidden": bool(hide),
                            "audit": result})

    @app.route("/api/registry/draft")
    def registry_draft():
        snap = collect.get_snapshot(cfg)
        draft = draft_from_snapshot(snap)
        return app.response_class(
            yaml.safe_dump(draft, sort_keys=False), mimetype="text/yaml")

    @app.route("/api/acks", methods=["GET", "POST"])
    def acks():
        if request.method == "POST":
            body = request.get_json(force=True) or {}
            fid = body.get("id")
            if not fid:
                return jsonify({"error": "id required"}), 400
            data = _load_acks()
            if body.get("ack", True):
                data[fid] = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                             "note": body.get("note", "")}
            else:
                data.pop(fid, None)
            os.makedirs(cfg["data"]["dir"], exist_ok=True)
            with open(_acks_path(), "w") as f:
                json.dump(data, f, indent=1)
            with lock:
                if cache["result"]:
                    cache["result"]["acks"] = data
        return jsonify(_load_acks())

    return app
