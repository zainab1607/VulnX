"""Check that the application's local styles and scripts are served."""

import pytest


@pytest.mark.parametrize(
    ("path", "mime_types"),
    [
        ("/static/css/main.css", ("text/css",)),
        ("/static/css/dashboard.css", ("text/css",)),
        ("/static/css/records.css", ("text/css",)),
        ("/static/js/auth.js", ("text/javascript", "application/javascript")),
        ("/static/js/dashboard.js", ("text/javascript", "application/javascript")),
        ("/static/js/records.js", ("text/javascript", "application/javascript")),
    ],
)
def test_static_asset(client, path, mime_types):
    response = client.get(path)
    assert response.status_code == 200
    assert response.mimetype in mime_types
    assert response.data
