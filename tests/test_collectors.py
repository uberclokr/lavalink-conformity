import copy
import io
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from conformity.collectors import make_collector  # noqa: E402
from conformity.collectors.edgeos import EdgeOsCollector  # noqa: E402
from conformity.collectors.routeros import RouterOsCollector  # noqa: E402
from conformity.config import DEFAULTS  # noqa: E402


def _rcfg(**overrides):
    rcfg = copy.deepcopy(DEFAULTS["routers"])
    rcfg["overrides"] = overrides
    return rcfg


def test_kind_override_survives_address_redirect():
    """The CR1 case: override keyed by the UISP-reported address must pin
    the kind even though collection is redirected to the mgmt address —
    detect_kind's probe must never run (it would hit the network)."""
    rcfg = _rcfg(**{"203.0.113.2": {"kind": "routeros",
                                    "address": "10.101.0.1"}})
    device = {"id": "cr", "name": "CR1.RBY.RVW", "ip": "203.0.113.2",
              "model": "UNKNOWN"}
    c = make_collector(device, rcfg)
    assert isinstance(c, RouterOsCollector)
    assert c.device["ip"] == "10.101.0.1"
    assert "10.101.0.1" in c.base


def test_model_hint_avoids_probing():
    c = make_collector({"id": "d", "name": "DR1.JSP.RVW", "ip": "10.101.1.1",
                        "model": "UISP-Console"}, _rcfg())
    assert isinstance(c, EdgeOsCollector)


def test_edgeos_zero_interfaces_fails_loudly(monkeypatch):
    """RouterOS accepts SSH but speaks its own CLI — an EdgeOS parse that
    yields no interfaces must report failure, not silent empty facts."""
    import paramiko

    class DummyClient:
        def set_missing_host_key_policy(self, p):
            pass

        def connect(self, *a, **k):
            pass

        def exec_command(self, cmd, timeout=None):
            return None, io.BytesIO(b""), None

        def close(self):
            pass

    monkeypatch.setattr(paramiko, "SSHClient", DummyClient)
    c = EdgeOsCollector({"id": "cr", "name": "CR1.RBY.RVW",
                         "ip": "10.101.0.1"},
                        {"username": "u", "password": "p", "ssh_port": 22,
                         "rest_port": 443, "verify_ssl": False,
                         "timeout_s": 1})
    facts = c.collect()
    assert facts["reachable"] is False
    assert "wrong collector kind" in facts["error"]
