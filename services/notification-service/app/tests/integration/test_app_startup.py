from app.main import app


def test_app_imports_and_registers_expected_routes():
    paths = {route.path for route in app.routes}
    assert "/health" in paths
    assert "/internal/v1/notifications/otp" in paths
    assert "/internal/v1/notifications/email" in paths
    assert "/internal/v1/notifications/{notification_id}" in paths


def test_health_endpoint(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["service"] == "notification-service"
    assert resp.json()["status"] == "healthy"
