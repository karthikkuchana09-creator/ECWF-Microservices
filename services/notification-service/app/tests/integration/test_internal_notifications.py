from app.core.config import settings
from app.models.notification.notification_log import NotificationLog


def _api_key_header():
    return {"X-Internal-API-Key": settings.INTERNAL_API_KEY}


def test_internal_otp_requires_api_key(client):
    resp = client.post(
        "/internal/v1/notifications/otp",
        json={"recipient": "admin@acme.com", "otp_code": "123456"},
    )
    assert resp.status_code == 403


def test_internal_otp_rejects_invalid_api_key(client):
    resp = client.post(
        "/internal/v1/notifications/otp",
        json={"recipient": "admin@acme.com", "otp_code": "123456"},
        headers={"X-Internal-API-Key": "wrong-key"},
    )
    assert resp.status_code == 403


def test_internal_otp_creates_notification_log(client, session_factory):
    resp = client.post(
        "/internal/v1/notifications/otp",
        json={
            "recipient": "admin@acme.com",
            "otp_code": "123456",
            "expiry_minutes": 5,
        },
        headers=_api_key_header(),
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["notification_type"] == "otp"
    assert body["channel"] == "email"
    assert body["recipient"] == "admin@acme.com"
    assert body["status"] == "sent"

    db = session_factory()
    log = db.query(NotificationLog).filter_by(id=body["id"]).first()
    db.close()
    assert log is not None
    assert log.template_name == "otp"
    assert log.status == "sent"
