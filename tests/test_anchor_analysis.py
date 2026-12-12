import json

from minimal_ca.anchor_analysis import analyze_anchor_observations


def test_analysis_keeps_observed_anchor_unapproved(tmp_path):
    tls = tmp_path / "tls.json"
    tls.write_text(json.dumps({
        "hostname": "example.test",
        "observed_at": "2026-12-12T00:00:00+00:00",
        "vantage": "test runner",
        "path_validation": {
            "verified": True,
            "trust_store": "test trust store",
            "verified_chain_subjects": ["CN=example.test", "CN=Example Root"],
            "selected_trust_anchor": {
                "subject": "CN=Example Root",
                "issuer": "CN=Example Root",
                "serial_number_hex": "01",
                "sha256_fingerprint": "ab" * 32,
                "is_self_issued": True,
            },
        },
    }), encoding="utf-8")

    result = analyze_anchor_observations([tls])

    assert len(result["candidate_trust_anchors"]) == 1
    assert result["candidate_trust_anchors"][0]["classification"] == "self-issued root certificate"
    assert result["policy"]["approved"] is False
    assert result["policy"]["automatic_approval"] is False


def test_analysis_keeps_non_self_issued_anchor_distinct(tmp_path):
    tls = tmp_path / "tls.json"
    tls.write_text(json.dumps({
        "hostname": "example.test",
        "path_validation": {
            "verified": True,
            "selected_trust_anchor": {
                "subject": "CN=Private Anchor",
                "issuer": "CN=Upstream CA",
                "sha256_fingerprint": "cd" * 32,
                "is_self_issued": False,
            },
        },
    }), encoding="utf-8")

    result = analyze_anchor_observations([tls])

    assert "non-self-issued" in result["candidate_trust_anchors"][0]["classification"]
