from unittest.mock import Mock, patch

import pytest
import requests

from minimal_ca.ct import collect_observations, query_crtsh


@patch("minimal_ca.ct.requests.get")
def test_query_crtsh_returns_json_rows(mock_get):
    response = Mock()
    response.json.return_value = [{"id": 123, "issuer_name": "Example Issuer"}]
    response.raise_for_status.return_value = None
    mock_get.return_value = response

    rows = query_crtsh("example.com")

    assert rows == [{"id": 123, "issuer_name": "Example Issuer"}]
    response.raise_for_status.assert_called_once()
    assert mock_get.call_args.kwargs["params"] == {"q": "example.com", "output": "json"}


@patch("minimal_ca.ct.requests.get")
def test_query_crtsh_rejects_non_list_response(mock_get):
    response = Mock()
    response.json.return_value = {"unexpected": "object"}
    response.raise_for_status.return_value = None
    mock_get.return_value = response

    with pytest.raises(ValueError):
        query_crtsh("example.com")


@patch("minimal_ca.ct.time.sleep")
@patch("minimal_ca.ct.requests.get")
def test_query_crtsh_retries_timeout(mock_get, mock_sleep):
    response = Mock()
    response.json.return_value = [{"id": 1}]
    response.raise_for_status.return_value = None
    mock_get.side_effect = [requests.Timeout("slow"), response]

    assert query_crtsh("example.com") == [{"id": 1}]
    assert mock_get.call_count == 2
    mock_sleep.assert_called_once_with(2.0)


@patch("minimal_ca.ct.query_crtsh", return_value=[{"id": 1}])
def test_collector_labels_data_as_ct_only(mock_query):
    result = collect_observations(["example.com"])

    assert result["source_type"] == "certificate-transparency"
    assert result["collection_status"] == "complete"
    assert result["results"][0]["hostname"] == "example.com"
    assert result["results"][0]["status"] == "success"
    assert "not assumed" in result["results"][0]["interpretation"]
    assert result["limitations"]
    mock_query.assert_called_once_with("example.com")


@patch("minimal_ca.ct.query_crtsh", side_effect=[requests.Timeout("crt.sh unavailable"), [{"id": 2}]])
def test_collector_records_host_failure_and_continues(mock_query):
    result = collect_observations(["failed.example", "ok.example"])

    assert result["collection_status"] == "partial"
    assert result["failed_hosts"] == 1
    assert result["successful_hosts"] == 1
    assert result["results"][0]["status"] == "unavailable"
    assert result["results"][0]["record_count"] is None
    assert result["results"][1]["status"] == "success"
