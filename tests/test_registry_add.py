import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from conformity.registry import (append_entry, load_registry,  # noqa: E402
                                 remove_list_entry)

BASE = """\
# header comment that must survive
blocks: []
subnets:
  - prefix: 10.201.6.0/24
    kind: customer

# blocklist comment that must survive
ignore_prefixes:
  - 198.51.100.0/30  # upstream transit
"""


def _write(tmp_path, text=BASE):
    p = tmp_path / "prefixes.yaml"
    p.write_text(text)
    return str(p)


def test_append_into_empty_section(tmp_path):
    p = _write(tmp_path)
    append_entry(p, "blocks",
                 ["  - prefix: 203.0.113.0/24", "    kind: public",
                  '    note: "test"'])
    reg = load_registry(p)
    assert [str(x["net"]) for x in reg.blocks] == ["203.0.113.0/24"]
    text = open(p).read()
    assert "# header comment that must survive" in text
    assert "# blocklist comment that must survive" in text


def test_append_into_populated_section(tmp_path):
    p = _write(tmp_path)
    append_entry(p, "subnets",
                 ["  - prefix: 10.201.10.0/24", "    kind: customer"])
    reg = load_registry(p)
    assert set(reg.overrides) == {"10.201.6.0/24", "10.201.10.0/24"}


def test_append_ignore_plain_string(tmp_path):
    p = _write(tmp_path)
    append_entry(p, "ignore_prefixes", ["  - 192.0.2.0/24  # provider"])
    reg = load_registry(p)
    assert reg.is_ignored("192.0.2.7")
    assert reg.is_ignored("198.51.100.1")  # original entry intact


def test_append_missing_section(tmp_path):
    p = _write(tmp_path, "subnets: []\n")
    append_entry(p, "blocks",
                 ["  - prefix: 10.201.0.0/16", "    kind: private"])
    reg = load_registry(p)
    assert reg.is_ours("10.201.5.9")


def test_legacy_flat_sections_still_load(tmp_path):
    p = _write(tmp_path, "public_pools:\n  - prefix: 203.0.113.0/24\n"
                         "mgmt_prefixes:\n  - prefix: 10.101.5.0/24\n")
    reg = load_registry(p)
    assert reg.is_ours("203.0.113.7")
    assert reg.is_ours("10.101.5.7")
    assert reg.block_for("203.0.113.7")["kind"] == "public"


def test_hide_then_unhide_roundtrip(tmp_path):
    p = _write(tmp_path)
    append_entry(p, "hidden", ["  - 10.101.0.1/32  # loopback, already in the /24"])
    assert load_registry(p).is_hidden("10.101.0.1/32")
    assert remove_list_entry(p, "hidden", "10.101.0.1/32")
    assert not load_registry(p).is_hidden("10.101.0.1/32")
    # unrelated content is untouched
    text = open(p).read()
    assert "# header comment that must survive" in text
    assert "10.201.6.0/24" in text


def test_unhide_leaves_other_hidden_entries(tmp_path):
    p = _write(tmp_path)
    append_entry(p, "hidden", ["  - 10.101.0.1/32"])
    append_entry(p, "hidden", ["  - 10.0.0.0/8  # noisy"])
    remove_list_entry(p, "hidden", "10.101.0.1/32")
    reg = load_registry(p)
    assert reg.hidden == {"10.0.0.0/8"}


def test_unhide_missing_entry_is_a_noop(tmp_path):
    p = _write(tmp_path)
    assert remove_list_entry(p, "hidden", "192.0.2.0/24") is False


def test_result_is_valid_yaml_every_time(tmp_path):
    import yaml
    p = _write(tmp_path)
    append_entry(p, "blocks", ["  - prefix: 203.0.113.0/24"])
    append_entry(p, "blocks", ["  - prefix: 198.51.100.0/30"])
    append_entry(p, "ignore_prefixes", ["  - 192.0.2.0/24  # doc net"])
    data = yaml.safe_load(open(p))
    assert len(data["blocks"]) == 2
    assert len(data["ignore_prefixes"]) == 2
