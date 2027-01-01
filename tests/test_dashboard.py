"""Check the dashboard response."""


def test_dashboard_renders(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"Dashboard overview" in response.data
    assert b"Recent records" in response.data
    assert b"Sign in required" in response.data
    assert b"Sample data" not in response.data
    assert b"recent-assessments-body" in response.data
    assert b"latest-findings-body" in response.data
    assert b"recent-records-body" in response.data
    assert b"recent-activity-body" in response.data


def test_forgot_password_clearly_labels_unconfigured_email_reset(client):
    response = client.get("/forgot-password")
    assert response.status_code == 200
    assert b"Local Workspace Notice" in response.data
    assert b"not configured" in response.data
