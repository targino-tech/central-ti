import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.config import get_settings
from app.db import Base, get_db, make_engine
from app.main import app
from app.models import User
from app.security import passwords

PASSWORD = "test-only-password-123"


@pytest.fixture
def database(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'test.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as db:
        for role in ("admin", "technician", "viewer"):
            db.add(
                User(
                    email=f"{role}@example.test",
                    name=role,
                    role=role,
                    password_hash=passwords.hash(PASSWORD),
                )
            )
        db.commit()
    yield factory
    engine.dispose()


@pytest.fixture
def client(database):
    def override_db():
        with database() as db:
            yield db

    app.dependency_overrides[get_db] = override_db
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()


@pytest.fixture
def headers(client):
    result = {}
    for role in ("admin", "technician", "viewer"):
        response = client.post(
            "/api/v1/auth/login", json={"email": f"{role}@example.test", "password": PASSWORD}
        )
        assert response.status_code == 200
        result[role] = {"Authorization": f"Bearer {response.json()['access_token']}"}
    return result


@pytest.fixture
def settings(monkeypatch):
    s = get_settings().model_copy(deep=True)
    for field in (
        "cloudflare_api_token",
        "unifi_base_url",
        "unifi_api_key",
        "unifi_site_id",
        "google_service_account_file",
        "google_delegated_admin",
        "ad_host",
        "ad_bind_dn",
        "ad_password",
        "ad_base_dn",
        "printer_snmp_community",
        "remote_support_url_template",
    ):
        setattr(s, field, "")
    monkeypatch.setattr("app.main.get_settings", lambda: s)
    monkeypatch.setattr("app.integrations.get_settings", lambda: s)
    monkeypatch.setattr("app.monitoring.get_settings", lambda: s)
    return s
