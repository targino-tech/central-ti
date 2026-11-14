import asyncio
from contextlib import contextmanager
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import func, select

from app.integrations import IntegrationError, ad, google, printer_read, run_sync
from app.models import Alert, Asset, DirectoryEntry, Metric


def mock_http(monkeypatch, handler):
    @contextmanager
    def client(_):
        with httpx.Client(transport=httpx.MockTransport(handler)) as http:
            yield http

    monkeypatch.setattr("app.integrations.client", client)


def test_cloudflare_pagination_read_only_and_idempotence(monkeypatch, settings, database):
    settings.cloudflare_api_token = "secret-test-token"
    calls = []

    def handler(request):
        assert request.method == "GET"
        assert request.headers["Authorization"] == "Bearer secret-test-token"
        page = int(request.url.params["page"])
        calls.append(page)
        return httpx.Response(
            200,
            json={
                "success": True,
                "result": [
                    {
                        "id": f"zone-{page}",
                        "name": f"domain{page}.test",
                        "status": "active",
                        "paused": False,
                    }
                ],
                "result_info": {"total_pages": 2},
            },
        )

    mock_http(monkeypatch, handler)
    with database() as db:
        assert run_sync(db, "cloudflare").count == 2
        assert run_sync(db, "cloudflare").state == "success"
        assert db.scalar(select(func.count()).select_from(Asset)) == 2
        assert {a.status for a in db.scalars(select(Asset))} == {"unknown"}
    assert calls == [1, 2, 1, 2]


def test_unifi_offline_recovery_and_preserves_local_binding(monkeypatch, settings, database):
    settings.unifi_base_url = "https://unifi.example.test/proxy/network/integration/v1"
    settings.unifi_api_key = "unifi-test-token"
    settings.unifi_site_id = "site-test"
    state = "OFFLINE"

    def handler(request):
        assert request.url.path.endswith("/sites/site-test/devices")
        assert request.headers["X-API-Key"] == "unifi-test-token"
        return httpx.Response(
            200,
            json={
                "data": [
                    {
                        "id": "ap-1",
                        "name": "AP Recepção",
                        "features": ["accessPoint"],
                        "state": state,
                        "ipAddress": "192.168.10.2",
                        "model": "U6 Pro",
                    }
                ],
                "totalCount": 1,
            },
        )

    mock_http(monkeypatch, handler)
    with database() as db:
        assert run_sync(db, "unifi").state == "success"
        asset = db.scalar(select(Asset))
        assert asset.kind == "access_point"
        assert asset.status == "offline"
        assert db.scalar(select(Alert)).state == "open"
        asset.details = {**asset.details, "remote_device_id": "keep-this"}
        db.commit()
        state = "ONLINE"
        assert run_sync(db, "unifi").state == "success"
        assert asset.status == "online"
        assert asset.last_seen is not None
        assert asset.details["remote_device_id"] == "keep-this"
        assert db.scalar(select(Alert)).state == "resolved"


def test_google_delegation_read_only_scope_and_pagination(monkeypatch, settings):
    from google.oauth2 import service_account

    class FakeCredentials:
        token = "google-test-token"

        def with_subject(self, subject):
            assert subject == "admin@example.test"
            return self

        def refresh(self, request):
            pass

    def credentials(filename, scopes):
        assert filename == "test-account.json"
        assert scopes == ["https://www.googleapis.com/auth/admin.directory.user.readonly"]
        return FakeCredentials()

    monkeypatch.setattr(service_account.Credentials, "from_service_account_file", credentials)
    settings.google_service_account_file = "test-account.json"
    settings.google_delegated_admin = "admin@example.test"

    def handler(request):
        second = request.url.params.get("pageToken") == "page-2"
        body = {
            "users": [
                {
                    "id": "u2" if second else "u1",
                    "primaryEmail": "person@example.test",
                    "name": {"fullName": "Pessoa"},
                    "suspended": second,
                }
            ]
        }
        if not second:
            body["nextPageToken"] = "page-2"
        return httpx.Response(200, json=body)

    mock_http(monkeypatch, handler)
    records = google(settings)
    assert [r["enabled"] for r in records] == [True, False]


def test_ldaps_read_only_search_and_disabled_accounts(monkeypatch, settings):
    import ssl

    import ldap3

    class FakeConnection:
        result = {"result": 0}

        def __init__(self, server, **kwargs):
            assert kwargs["auto_referrals"] is False
            self.extend = SimpleNamespace(standard=SimpleNamespace(paged_search=self.search))

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def search(self, base, ldap_filter, scope, **kwargs):
            assert base == "DC=example,DC=test"
            assert "objectClass=user" in ldap_filter
            return [
                {
                    "type": "searchResEntry",
                    "dn": "CN=Pessoa,DC=example,DC=test",
                    "attributes": {
                        "objectGUID": "guid-1",
                        "displayName": ["Pessoa"],
                        "mail": [],
                        "userPrincipalName": ["person@example.test"],
                        "userAccountControl": 514,
                    },
                }
            ]

    def server(host, **kwargs):
        assert kwargs["use_ssl"] is True
        assert kwargs["tls"].validate == ssl.CERT_REQUIRED
        return object()

    monkeypatch.setattr(ldap3, "Server", server)
    monkeypatch.setattr(ldap3, "Connection", FakeConnection)
    settings.ad_base_dn = "DC=example,DC=test"
    records = ad(settings)
    assert records[0]["enabled"] is False
    assert records[0]["email"] == "person@example.test"


def test_failed_provider_does_not_persist_partial_data_or_leak_secret(
    monkeypatch, settings, database
):
    settings.cloudflare_api_token = "do-not-leak-secret"

    def bad_provider(_):
        raise RuntimeError("do-not-leak-secret")

    monkeypatch.setattr("app.integrations.cloudflare", bad_provider)
    with database() as db:
        run = run_sync(db, "cloudflare")
        assert run.state == "failed"
        assert "do-not-leak-secret" not in run.error
        assert run.finished_at is not None
        assert db.scalar(select(func.count()).select_from(Asset)) == 0


def test_failed_second_page_does_not_import_first_page(monkeypatch, settings, database):
    settings.cloudflare_api_token = "test-token"

    def handler(request):
        if request.url.params["page"] == "2":
            return httpx.Response(503, text="secret upstream error")
        return httpx.Response(
            200,
            json={
                "success": True,
                "result": [
                    {"id": "zone-1", "name": "example.test", "status": "active", "paused": False}
                ],
                "result_info": {"total_pages": 2},
            },
        )

    mock_http(monkeypatch, handler)
    with database() as db:
        assert run_sync(db, "cloudflare").state == "failed"
        assert db.scalar(select(func.count()).select_from(Asset)) == 0


def test_directory_sync_separate_from_application_users(monkeypatch, settings, database):
    settings.ad_host = "ad.example.test"
    settings.ad_bind_dn = "service"
    settings.ad_password = "secret"
    settings.ad_base_dn = "DC=example,DC=test"
    monkeypatch.setattr(
        "app.integrations.ad",
        lambda _: [
            {
                "external_id": "person-guid",
                "name": "Pessoa",
                "email": "p@example.test",
                "enabled": True,
            }
        ],
    )
    with database() as db:
        assert run_sync(db, "ad").count == 1
        assert run_sync(db, "ad").count == 1
        assert db.scalar(select(func.count()).select_from(DirectoryEntry)) == 1


def test_printer_partial_failure_preserves_other_metrics(monkeypatch, settings, database):
    settings.printer_snmp_community = "readonly-test"

    async def read(ip, community):
        if ip.endswith(".2"):
            raise RuntimeError("network failure")
        return {"uptime_seconds": 100, "toner_percent": 5}

    monkeypatch.setattr("app.integrations.printer_read", read)
    with database() as db:
        for index in (1, 2):
            db.add(Asset(name=f"Printer {index}", kind="printer", ip_address=f"192.168.10.{index}"))
        db.commit()
        run = run_sync(db, "printers")
        assert run.state == "partial"
        assert run.count == 1
        assert db.scalar(select(func.count()).select_from(Metric)) == 1
        assert {a.code for a in db.scalars(select(Alert))} == {"offline", "toner_percent"}


def test_snmp_oid_conversion_and_unknown_toner(monkeypatch):
    import pysnmp.hlapi.v3arch.asyncio as snmp

    closed = []

    class Engine:
        def close_dispatcher(self):
            closed.append(True)

    async def create(*args, **kwargs):
        return object()

    level = 25

    async def get(*args):
        return None, 0, 0, [("uptime", 12300), ("max", 100), ("level", level)]

    monkeypatch.setattr(snmp, "SnmpEngine", Engine)
    monkeypatch.setattr(snmp.UdpTransportTarget, "create", create)
    monkeypatch.setattr(snmp, "get_cmd", get)
    assert asyncio.run(printer_read("192.168.1.10", "test")) == {
        "uptime_seconds": 123,
        "toner_percent": 25,
    }
    level = -2
    assert "toner_percent" not in asyncio.run(printer_read("192.168.1.10", "test"))
    assert len(closed) == 2


@pytest.mark.parametrize(
    "ip", ["127.0.0.1", "169.254.169.254", "8.8.8.8", "::1", "0.0.0.0", "224.0.0.1"]
)
def test_printer_disallows_non_management_targets(ip):
    with pytest.raises(IntegrationError):
        asyncio.run(printer_read(ip, "test"))


def test_unconfigured_integrations_and_no_secrets_in_api(client, headers, settings):
    response = client.get("/api/v1/integrations", headers=headers["admin"])
    assert all(not p["configured"] for p in response.json())
    assert (
        client.post("/api/v1/integrations/google/sync", headers=headers["admin"]).status_code == 409
    )
    assert (
        client.post("/api/v1/integrations/unknown/sync", headers=headers["admin"]).status_code
        == 404
    )
    assert client.get("/api/v1/integrations", headers=headers["viewer"]).status_code == 403
