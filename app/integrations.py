"""Conectores somente leitura. Nunca retornam credenciais ou corpos de erros remotos."""

import asyncio
import ipaddress
import ssl
from urllib.parse import quote

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.models import Asset, DirectoryEntry, IntegrationRun, now
from app.monitoring import record_telemetry, set_alert

PROVIDERS = ("cloudflare", "unifi", "google", "ad", "printers")


class IntegrationError(Exception):
    pass


def configured(provider: str, s: Settings) -> bool:
    required = {
        "cloudflare": [s.cloudflare_api_token],
        "unifi": [s.unifi_base_url, s.unifi_api_key, s.unifi_site_id],
        "google": [s.google_service_account_file, s.google_delegated_admin],
        "ad": [s.ad_host, s.ad_bind_dn, s.ad_password, s.ad_base_dn],
        "printers": [s.printer_snmp_community],
    }
    return all(required.get(provider, [])) if provider in required else False


def client(s: Settings) -> httpx.Client:
    context = ssl.create_default_context(cafile=s.integration_ca_file or None)
    return httpx.Client(timeout=20, verify=context, follow_redirects=False)


def get_json(http: httpx.Client, url: str, **kwargs) -> dict:
    response = http.get(url, **kwargs)
    response.raise_for_status()
    return response.json()


def cloudflare(s: Settings) -> list[dict]:
    records = []
    with client(s) as http:
        for page in range(1, 10001):
            body = get_json(
                http,
                "https://api.cloudflare.com/client/v4/zones",
                headers={"Authorization": f"Bearer {s.cloudflare_api_token}"},
                params={"page": page, "per_page": 50},
            )
            if body.get("success") is not True:
                raise IntegrationError("A API Cloudflare recusou a consulta")
            for zone in body["result"]:
                records.append(
                    {
                        "external_id": zone["id"],
                        "name": zone["name"],
                        "kind": "domain",
                        "details": {"zone_status": zone["status"], "paused": zone["paused"]},
                    }
                )
            if page >= body["result_info"]["total_pages"]:
                return records
    raise IntegrationError("Paginação Cloudflare excedeu o limite")


def unifi(s: Settings) -> list[dict]:
    records = []
    url = f"{s.unifi_base_url}/sites/{quote(s.unifi_site_id, safe='')}/devices"
    with client(s) as http:
        for offset in range(0, 100000, 100):
            body = get_json(
                http,
                url,
                headers={"X-API-Key": s.unifi_api_key},
                params={"offset": offset, "limit": 100},
            )
            for device in body["data"]:
                features = device.get("features", [])
                kind = (
                    "access_point"
                    if "accessPoint" in features
                    else "switch"
                    if "switching" in features
                    else "other"
                )
                records.append(
                    {
                        "external_id": device["id"],
                        "name": device.get("name") or device["id"],
                        "kind": kind,
                        "ip_address": device.get("ipAddress"),
                        "status": "online" if device.get("state") == "ONLINE" else "offline",
                        "monitored": True,
                        "details": {
                            "model": device.get("model"),
                            "mac": device.get("macAddress"),
                            "firmware": device.get("firmwareVersion"),
                            "state": device.get("state"),
                        },
                    }
                )
            if offset + len(body["data"]) >= body["totalCount"]:
                return records
            if not body["data"]:
                raise IntegrationError("Paginação UniFi sem progresso")
    raise IntegrationError("Paginação UniFi excedeu o limite")


def google(s: Settings) -> list[dict]:
    from google.auth.transport.requests import Request
    from google.oauth2 import service_account

    credentials = service_account.Credentials.from_service_account_file(
        s.google_service_account_file,
        scopes=["https://www.googleapis.com/auth/admin.directory.user.readonly"],
    ).with_subject(s.google_delegated_admin)
    credentials.refresh(Request())
    records = []
    page_token = None
    with client(s) as http:
        for _ in range(10000):
            params = {"customer": s.google_customer, "maxResults": 500}
            if page_token:
                params["pageToken"] = page_token
            body = get_json(
                http,
                "https://admin.googleapis.com/admin/directory/v1/users",
                headers={"Authorization": f"Bearer {credentials.token}"},
                params=params,
            )
            for user in body.get("users", []):
                records.append(
                    {
                        "external_id": user["id"],
                        "email": user.get("primaryEmail"),
                        "name": user.get("name", {}).get("fullName") or user["primaryEmail"],
                        "enabled": not user.get("suspended", False),
                    }
                )
            page_token = body.get("nextPageToken")
            if not page_token:
                return records
    raise IntegrationError("Paginação Google excedeu o limite")


def ad(s: Settings) -> list[dict]:
    from ldap3 import SUBTREE, Connection, Server, Tls

    tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=s.integration_ca_file or None)
    server = Server(s.ad_host, port=s.ad_port, use_ssl=True, tls=tls, connect_timeout=10)
    records = []
    with Connection(
        server,
        user=s.ad_bind_dn,
        password=s.ad_password,
        auto_bind=True,
        receive_timeout=20,
        raise_exceptions=True,
        auto_referrals=False,
    ) as conn:
        entries = conn.extend.standard.paged_search(
            s.ad_base_dn,
            "(&(objectCategory=person)(objectClass=user))",
            SUBTREE,
            attributes=[
                "objectGUID",
                "displayName",
                "mail",
                "userPrincipalName",
                "userAccountControl",
            ],
            paged_size=500,
            generator=True,
        )
        for entry in entries:
            if entry["type"] != "searchResEntry":
                continue
            attrs = entry["attributes"]

            def scalar(key, fallback=None, attrs=attrs):
                value = attrs.get(key, fallback)
                return (value[0] if value else fallback) if isinstance(value, list) else value

            records.append(
                {
                    "external_id": str(scalar("objectGUID") or entry["dn"]),
                    "email": scalar("mail") or scalar("userPrincipalName"),
                    "name": scalar("displayName") or entry["dn"],
                    "enabled": not bool(int(scalar("userAccountControl", 0)) & 2),
                }
            )
        if conn.result.get("result", 0) != 0:
            raise IntegrationError("Consulta AD incompleta")
    return records


async def printer_read(ip: str, community: str) -> dict:
    from pysnmp.hlapi.v3arch.asyncio import (
        CommunityData,
        ContextData,
        ObjectIdentity,
        ObjectType,
        SnmpEngine,
        UdpTransportTarget,
        get_cmd,
    )

    # Endereços de impressora são IPs privados explícitos, cadastrados por um administrador.
    address = ipaddress.ip_address(ip)
    if (
        not address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
    ):
        raise IntegrationError("Impressora deve usar IP privado da rede de gerenciamento")
    engine = SnmpEngine()
    try:
        error, status, _, bindings = await get_cmd(
            engine,
            CommunityData(community, mpModel=1),
            await UdpTransportTarget.create((ip, 161), timeout=2, retries=1),
            ContextData(),
            ObjectType(ObjectIdentity("1.3.6.1.2.1.1.3.0")),
            # Printer-MIB: primeira unidade de suprimento. Outros índices variam por modelo.
            ObjectType(ObjectIdentity("1.3.6.1.2.1.43.11.1.1.8.1.1")),
            ObjectType(ObjectIdentity("1.3.6.1.2.1.43.11.1.1.9.1.1")),
        )
        if error or status:
            raise IntegrationError("Sem resposta SNMP válida")

        def number(index):
            try:
                return float(bindings[index][1])
            except (ValueError, TypeError):
                return None

        uptime, maximum, level = [number(i) for i in range(3)]
        if uptime is None:
            raise IntegrationError("Impressora não retornou sysUpTime")
        result = {"uptime_seconds": uptime / 100}
        if maximum and maximum > 0 and level is not None and 0 <= level <= maximum:
            result["toner_percent"] = level / maximum * 100
        return result
    finally:
        engine.close_dispatcher()


def sync_printers(db: Session, s: Settings) -> tuple[int, int]:
    count = 0
    failed = 0
    for asset in db.scalars(
        select(Asset).where(Asset.kind == "printer", Asset.ip_address.is_not(None))
    ):
        try:
            values = asyncio.run(printer_read(asset.ip_address, s.printer_snmp_community))
        except Exception:
            # Falha isolada não impede coleta das demais impressoras.
            failed += 1
            asset.monitored = True
            asset.status = "offline"
            set_alert(db, asset, "offline", True, "Falha de comunicação SNMP com a impressora")
        else:
            record_telemetry(db, asset, values)
            count += 1
    return count, failed


def sync_records(db: Session, provider: str, records: list[dict]) -> int:
    directory = provider in ("google", "ad")
    model = DirectoryEntry if directory else Asset
    for record in records:
        existing = db.scalar(
            select(model).where(
                model.source == provider,
                model.external_id == record["external_id"],
            )
        )
        if existing is None:
            existing = model(source=provider, **record)
            db.add(existing)
        else:
            # Preserva o vínculo de suporte atribuído localmente.
            if not directory:
                record["details"] = {**record.get("details", {})}
                if "remote_device_id" in existing.details:
                    record["details"]["remote_device_id"] = existing.details["remote_device_id"]
            for key, value in record.items():
                setattr(existing, key, value)
        if directory:
            existing.synced_at = now()
        elif existing.monitored:
            if existing.status == "online":
                existing.last_seen = now()
            db.flush()
            set_alert(
                db,
                existing,
                "offline",
                existing.status == "offline",
                "Dispositivo offline no UniFi",
            )
    return len(records)


def run_sync(db: Session, provider: str, actor_id: str | None = None) -> IntegrationRun:
    from app.security import audit

    s = get_settings()
    if provider not in PROVIDERS or not configured(provider, s):
        raise IntegrationError("Integração não configurada")
    run = IntegrationRun(provider=provider)
    db.add(run)
    db.flush()
    audit(db, actor_id, f"integration.sync.{provider}", run.id)
    db.commit()
    try:
        if provider == "printers":
            count, failed = sync_printers(db, s)
            run.count = count
            if failed:
                run.state = "partial"
                run.error = f"Falha de coleta em {failed} impressora(s); consulte os alertas"
            else:
                run.state = "success"
        else:
            records = {"cloudflare": cloudflare, "unifi": unifi, "google": google, "ad": ad}[
                provider
            ](s)
            run.count = sync_records(db, provider, records)
            run.state = "success"
        run.finished_at = now()
        db.commit()
    except Exception:
        db.rollback()
        run = db.get(IntegrationRun, run.id)
        run.state = "failed"
        # Nunca grave str(exc): bibliotecas podem incluir tokens, DN ou respostas externas.
        run.error = (
            "Falha na integração. Verifique credenciais, permissões, conectividade e versão da API."
        )
        run.finished_at = now()
        db.commit()
    return run
