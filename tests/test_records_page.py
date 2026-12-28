"""Check the Records interface markup."""


def test_records_page_renders(auth_client):
    response = auth_client.get("/records")
    assert response.status_code == 200
    assert b"records-body" in response.data
    assert b"record-dialog" in response.data
    assert b"category-filter" in response.data
    assert b"status-filter" in response.data
