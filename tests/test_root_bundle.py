from unittest.mock import Mock, patch

import pytest

from minimal_ca.root_bundle import fetch_google_roots


@patch("minimal_ca.root_bundle.requests.get")
def test_google_bundle_rejects_empty_certificate_payload(mock_get):
    response = Mock()
    response.content = b"not a PEM bundle"
    response.raise_for_status.return_value = None
    mock_get.return_value = response

    with pytest.raises(ValueError):
        fetch_google_roots()
