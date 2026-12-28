"""Check the dashboard response."""


def test_dashboard_renders(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"Dashboard overview" in response.data
    assert b"Recent records" in response.data
