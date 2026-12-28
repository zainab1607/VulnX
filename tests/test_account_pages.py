"""Check account page rendering only."""

import pytest


@pytest.mark.parametrize(
    ("path", "heading"),
    [("/login", b"Welcome back"), ("/register", b"Create an account")],
)
def test_account_page_renders(client, path, heading):
    response = client.get(path)
    assert response.status_code == 200
    assert heading in response.data
