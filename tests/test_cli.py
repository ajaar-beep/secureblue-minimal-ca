from pathlib import Path

import pytest

from minimal_ca.cli import load_hostnames


def test_load_expanded_service_inventory():
    path = Path("targets/services.yaml")
    hosts = load_hostnames(path)
    assert len(hosts) >= 20
    assert len(hosts) == len(set(hosts))
    assert {
        "google.com", "ghcr.io", "registry-1.docker.io",
        "mirrors.fedoraproject.org", "dl.flathub.org",
        "dns.quad9.net", "dns.adguard-dns.com",
        "en.wikipedia.org", "www.youtube.com", "www.ssl.com",
    }.issubset(set(hosts))


def test_reject_invalid_target_document(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_text("not_targets: []", encoding="utf-8")
    with pytest.raises(ValueError):
        load_hostnames(path)


def test_reject_non_string_hostnames(tmp_path):
    path = tmp_path / "bad-hosts.yaml"
    path.write_text("targets:\n  - hostnames: [123]\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_hostnames(path)
