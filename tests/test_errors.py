"""Check the default response for an unknown page."""


def test_unknown_page_returns_404(client):
    assert client.get("/page-that-does-not-exist").status_code == 404
