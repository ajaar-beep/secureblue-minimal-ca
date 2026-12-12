from pathlib import Path

import pytest

from minimal_ca.cli import load_hostnames


def test_load_initial_targets():
    path = Path("targets/services.yaml")
    assert load_hostnames(path) == ["ghcr.io", "google.com", "www.google.com"]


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
