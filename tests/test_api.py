from datetime import timedelta

import pytest
from sqlalchemy import select

from app.models import AccessToken, AgentCredential, Alert, Asset, RemoteSession, User, now
from app.security import digest
from tests.conftest import PASSWORD

P = "/api/v1"


def new_asset(client, headers, kind="computer", **kwargs):
    response = client.post(
        f"{P}/assets",
        headers=headers["admin"],
        json={"name": "PC Financeiro", "kind": kind, **kwargs},
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def new_agent(client, headers, asset_id):
    response = client.post(f"{P}/assets/{asset_id}/agent-token", headers=headers["admin"])
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['token']}"}


def test_health_openapi_and_auth_boundary(client):
    assert client.get("/health/live").status_code == 200
    assert client.get("/health/ready").status_code == 200
    schema = client.get("/openapi.json")
    assert schema.status_code == 200
    assert f"{P}/agent/telemetry" in schema.json()["paths"]
    assert client.get(f"{P}/assets").status_code == 401
    assert (
        client.post(
            f"{P}/auth/login", json={"email": "missing@example.test", "password": "bad"}
        ).status_code
        == 401
    )


def test_logout_expiry_and_hashed_tokens(client, headers, database):
    raw = headers["admin"]["Authorization"].split()[1]
    with database() as db:
        assert db.get(AccessToken, raw) is None
        assert db.get(AccessToken, digest(raw)) is not None
    assert client.post(f"{P}/auth/logout", headers=headers["admin"]).status_code == 204
    assert client.get(f"{P}/auth/me", headers=headers["admin"]).status_code == 401
    with database() as db:
        token = db.get(AccessToken, digest(headers["viewer"]["Authorization"].split()[1]))
        token.expires_at = now() - timedelta(seconds=1)
        db.commit()
    assert client.get(f"{P}/assets", headers=headers["viewer"]).status_code == 401


def test_roles_validation_and_pagination(client, headers):
    assert (
        client.post(
            f"{P}/assets", headers=headers["viewer"], json={"name": "X", "kind": "computer"}
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{P}/assets",
            headers=headers["admin"],
            json={"name": "X", "kind": "computer", "ip_address": "not-ip"},
        ).status_code
        == 422
    )
    asset_id = new_asset(client, headers)
    assert (
        client.patch(
            f"{P}/assets/{asset_id}", headers=headers["technician"], json={"location": "Matriz"}
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"{P}/assets/{asset_id}", headers=headers["technician"], json={"name": None}
        ).status_code
        == 422
    )
    assert (
        client.patch(
            f"{P}/assets/{asset_id}",
            headers=headers["technician"],
            json={"details": {"remote_device_id": "tampered"}},
        ).status_code
        == 422
    )
    assert client.get(f"{P}/assets?limit=5000", headers=headers["viewer"]).status_code == 422
    assert client.get(f"{P}/assets?offset=1", headers=headers["viewer"]).json() == []
    assert client.get(f"{P}/assets?search=%25", headers=headers["viewer"]).json() == []
    assert client.get(f"{P}/directory", headers=headers["viewer"]).status_code == 403
    assert client.get(f"{P}/audit", headers=headers["technician"]).status_code == 403


def test_user_creation_duplicate_deactivation(client, headers):
    body = {
        "name": "Outra conta",
        "email": "other@example.test",
        "password": PASSWORD,
        "role": "technician",
    }
    response = client.post(f"{P}/users", headers=headers["admin"], json=body)
    assert response.status_code == 201
    assert "password_hash" not in response.json()
    assert client.post(f"{P}/users", headers=headers["admin"], json=body).status_code == 409
    token = client.post(
        f"{P}/auth/login", json={"email": body["email"], "password": PASSWORD}
    ).json()["access_token"]
    assert (
        client.post(
            f"{P}/users/{response.json()['id']}/deactivate", headers=headers["admin"]
        ).status_code
        == 200
    )
    assert (
        client.get(f"{P}/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    )


def test_login_rate_limit(client):
    for _ in range(10):
        assert (
            client.post(
                f"{P}/auth/login", json={"email": "viewer@example.test", "password": "wrong"}
            ).status_code
            == 401
        )
    assert (
        client.post(
            f"{P}/auth/login", json={"email": "viewer@example.test", "password": PASSWORD}
        ).status_code
        == 429
    )


def test_agent_bound_to_asset_rotation_and_revocation(client, headers, database):
    asset_id = new_asset(client, headers)
    other_id = new_asset(client, headers)
    agent = new_agent(client, headers, asset_id)
    raw = agent["Authorization"].split()[1]
    with database() as db:
        assert db.get(AgentCredential, asset_id).digest == digest(raw)
    assert client.get(f"{P}/assets", headers=agent).status_code == 401
    assert (
        client.post(
            f"{P}/agent/telemetry", headers=headers["admin"], json={"cpu_percent": 20}
        ).status_code
        == 401
    )
    assert (
        client.post(
            f"{P}/agent/telemetry", headers=agent, json={"asset_id": other_id, "cpu_percent": 20}
        ).status_code
        == 422
    )
    assert (
        client.post(f"{P}/agent/telemetry", headers=agent, json={"cpu_percent": 20}).json()[
            "asset_id"
        ]
        == asset_id
    )
    new = new_agent(client, headers, asset_id)
    assert (
        client.post(f"{P}/agent/telemetry", headers=agent, json={"cpu_percent": 20}).status_code
        == 401
    )
    assert (
        client.post(
            f"{P}/assets/{asset_id}/agent-token/revoke", headers=headers["admin"]
        ).status_code
        == 204
    )
    assert (
        client.post(f"{P}/agent/telemetry", headers=new, json={"cpu_percent": 20}).status_code
        == 401
    )


def test_agent_inventory_bound_and_preserves_support_binding(client, headers, database):
    asset_id = new_asset(client, headers)
    agent = new_agent(client, headers, asset_id)
    client.post(
        f"{P}/assets/{asset_id}/remote-binding",
        headers=headers["admin"],
        json={"device_id": "PC123"},
    )
    payload = {
        "hostname": "PC-FIN01",
        "serial_number": "SN123",
        "os_name": "Windows 11",
        "os_version": "10.0",
        "total_memory_bytes": 17179869184,
    }
    assert client.post(f"{P}/agent/inventory", headers=agent, json=payload).status_code == 202
    assert (
        client.post(f"{P}/agent/inventory", headers=headers["admin"], json=payload).status_code
        == 401
    )
    assert (
        client.post(
            f"{P}/agent/inventory", headers=agent, json={**payload, "remote_device_id": "tampered"}
        ).status_code
        == 422
    )
    with database() as db:
        asset = db.get(Asset, asset_id)
        assert asset.hostname == "PC-FIN01"
        assert asset.serial_number == "SN123"
        assert asset.details["inventory"]["os_name"] == "Windows 11"
        assert asset.details["remote_device_id"] == "PC123"


@pytest.mark.parametrize(
    "payload",
    [{}, {"cpu_percent": 101}, {"memory_percent": -1}, {"disk_percent": "NaN"}, {"extra": 1}],
)
def test_invalid_telemetry(client, headers, payload):
    asset_id = new_asset(client, headers)
    agent = new_agent(client, headers, asset_id)
    assert client.post(f"{P}/agent/telemetry", headers=agent, json=payload).status_code == 422


def test_alert_lifecycle_and_stale_recovery(client, headers, database, settings):
    asset_id = new_asset(client, headers)
    agent = new_agent(client, headers, asset_id)
    for _ in range(2):
        assert (
            client.post(f"{P}/agent/telemetry", headers=agent, json={"cpu_percent": 99}).status_code
            == 202
        )
    alerts = client.get(f"{P}/alerts?state=open", headers=headers["viewer"]).json()
    assert len(alerts) == 1
    alert_id = alerts[0]["id"]
    assert (
        client.post(f"{P}/alerts/{alert_id}/acknowledge", headers=headers["technician"]).json()[
            "state"
        ]
        == "acknowledged"
    )
    client.post(f"{P}/agent/telemetry", headers=agent, json={"cpu_percent": 98})
    with database() as db:
        assert db.get(Alert, alert_id).state == "acknowledged"
        db.get(Asset, asset_id).last_seen = now() - timedelta(hours=1)
        db.commit()
    assert (
        client.post(f"{P}/monitoring/evaluate", headers=headers["technician"]).json()[
            "offline_assets"
        ]
        == 1
    )
    client.post(f"{P}/agent/telemetry", headers=agent, json={"cpu_percent": 10})
    assert client.get(f"{P}/alerts?state=open", headers=headers["viewer"]).json() == []
    assert (
        client.get(f"{P}/assets/{asset_id}", headers=headers["viewer"]).json()["status"] == "online"
    )
    client.post(f"{P}/agent/telemetry", headers=agent, json={"cpu_percent": 99})
    assert (
        client.get(f"{P}/alerts?state=open", headers=headers["viewer"]).json()[0]["id"] == alert_id
    )
    assert len(client.get(f"{P}/assets/{asset_id}/metrics", headers=headers["viewer"]).json()) == 5
    assert client.get(f"{P}/dashboard", headers=headers["viewer"]).json()["active_alerts"] == 1


def test_remote_provider_handoff_authorization_and_audit(client, headers, database, settings):
    settings.remote_support_url_template = "https://support.example.test/devices/{device_id}"
    asset_id = new_asset(client, headers)
    assert (
        client.post(
            f"{P}/assets/{asset_id}/remote-binding",
            headers=headers["technician"],
            json={"device_id": "PC123"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"{P}/assets/{asset_id}/remote-binding",
            headers=headers["admin"],
            json={"device_id": "../other"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"{P}/assets/{asset_id}/remote-binding",
            headers=headers["admin"],
            json={"device_id": "PC123"},
        ).status_code
        == 200
    )
    response = client.post(
        f"{P}/assets/{asset_id}/remote-sessions",
        headers=headers["technician"],
        json={"reason": "Chamado 123 - falha de aplicativo"},
    )
    assert response.status_code == 201
    session_id = response.json()["id"]
    assert "url" not in response.json()
    with database() as db:
        session = db.get(RemoteSession, session_id)
        session.requested_by = db.scalar(select(User).where(User.role == "admin")).id
        db.commit()
    assert (
        client.post(
            f"{P}/remote-sessions/{session_id}/launch",
            headers=headers["technician"],
            json={"reference": "Aceite no chamado 123"},
        ).status_code
        == 403
    )
    launch = client.post(
        f"{P}/remote-sessions/{session_id}/launch",
        headers=headers["admin"],
        json={"reference": "Aceite no chamado 123"},
    )
    assert launch.json()["url"] == "https://support.example.test/devices/PC123"
    assert (
        client.post(
            f"{P}/remote-sessions/{session_id}/launch",
            headers=headers["admin"],
            json={"reference": "Aceite no chamado 123"},
        ).status_code
        == 409
    )
    assert (
        client.post(f"{P}/remote-sessions/{session_id}/close", headers=headers["admin"]).json()[
            "status"
        ]
        == "closed"
    )
    events = client.get(f"{P}/audit", headers=headers["admin"]).json()
    assert "remote.launch" in {event["action"] for event in events}


def test_remote_request_expiry(client, headers, database, settings):
    settings.remote_support_url_template = "https://support.example.test/{device_id}"
    asset_id = new_asset(client, headers)
    client.post(
        f"{P}/assets/{asset_id}/remote-binding", headers=headers["admin"], json={"device_id": "PC"}
    )
    response = client.post(
        f"{P}/assets/{asset_id}/remote-sessions",
        headers=headers["admin"],
        json={"reason": "Suporte solicitado pelo colaborador"},
    )
    session_id = response.json()["id"]
    with database() as db:
        db.get(RemoteSession, session_id).expires_at = now() - timedelta(seconds=1)
        db.commit()
    assert (
        client.post(
            f"{P}/remote-sessions/{session_id}/launch",
            headers=headers["admin"],
            json={"reference": "Aceite no chamado 456"},
        ).status_code
        == 409
    )
