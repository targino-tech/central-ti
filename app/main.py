import secrets
from datetime import timedelta
from urllib.parse import quote

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import delete, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import schemas
from app.config import get_settings
from app.db import get_db
from app.integrations import PROVIDERS, IntegrationError, configured, run_sync
from app.models import (
    AccessToken,
    AgentCredential,
    Alert,
    Asset,
    AuditEvent,
    DirectoryEntry,
    IntegrationRun,
    Metric,
    RemoteSession,
    User,
    now,
)
from app.monitoring import evaluate_stale, record_telemetry
from app.security import (
    audit,
    bearer,
    current_user,
    digest,
    dummy_hash,
    issue_token,
    passwords,
    require,
)

app = FastAPI(
    title="Central TI",
    version="0.1.0",
    description="Inventário, saúde da infraestrutura, integrações e registro de suporte remoto. Datas em UTC.",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["Authorization", "Content-Type"],
)
PREFIX = "/api/v1"
reader = Depends(current_user)
technician = Depends(require("admin", "technician"))
admin = Depends(require("admin"))


@app.middleware("http")
async def response_security(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return response


def asset_or_404(db: Session, asset_id: str) -> Asset:
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(404, "Ativo não encontrado")
    return asset


def remote_or_404(db: Session, session_id: str) -> RemoteSession:
    session = db.get(RemoteSession, session_id)
    if not session:
        raise HTTPException(404, "Solicitação não encontrada")
    return session


@app.get("/health/live", tags=["Saúde"])
def liveness():
    return {"status": "ok"}


@app.get("/health/ready", tags=["Saúde"])
def readiness(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1 FROM users LIMIT 1"))
    except Exception:
        raise HTTPException(503, "Banco indisponível ou migrações pendentes") from None
    return {"status": "ready"}


@app.post(f"{PREFIX}/auth/login", tags=["Autenticação"])
def login(body: schemas.Login, request: Request, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    cutoff = now() - timedelta(minutes=15)
    # Limites persistidos, compartilhados entre processos, sem armazenar o e-mail tentado.
    account_key = digest(email)
    ip_key = digest(request.client.host if request.client else "unknown")
    for action, target, limit in [
        ("auth.failed.account", account_key, 10),
        ("auth.failed.ip", ip_key, 50),
    ]:
        attempts = db.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(
                AuditEvent.action == action,
                AuditEvent.target_id == target,
                AuditEvent.created_at > cutoff,
            )
        )
        if attempts >= limit:
            raise HTTPException(
                429, "Muitas tentativas; aguarde 15 minutos", headers={"Retry-After": "900"}
            )
    user = db.scalar(select(User).where(User.email == email))
    valid = passwords.verify(body.password, user.password_hash if user else dummy_hash)
    if not user or not valid or not user.active:
        audit(db, None, "auth.failed.account", account_key)
        audit(db, None, "auth.failed.ip", ip_key)
        db.commit()
        raise HTTPException(401, "Credenciais inválidas")
    db.execute(delete(AccessToken).where(AccessToken.expires_at <= now()))
    token, expires = issue_token(db, user)
    audit(db, user.id, "auth.login", user.id)
    db.commit()
    return {"access_token": token, "token_type": "bearer", "expires_at": expires}


@app.post(f"{PREFIX}/auth/logout", status_code=204, tags=["Autenticação"])
def logout(
    user: User = reader,
    credentials: HTTPAuthorizationCredentials = Depends(bearer),
    db: Session = Depends(get_db),
):
    db.execute(delete(AccessToken).where(AccessToken.digest == digest(credentials.credentials)))
    audit(db, user.id, "auth.logout", user.id)
    db.commit()
    return Response(status_code=204)


@app.get(f"{PREFIX}/auth/me", response_model=schemas.UserOut, tags=["Autenticação"])
def me(user: User = reader):
    return user


@app.post(f"{PREFIX}/users", response_model=schemas.UserOut, status_code=201, tags=["Usuários"])
def create_user(body: schemas.UserCreate, actor: User = admin, db: Session = Depends(get_db)):
    user = User(
        email=body.email.strip().lower(),
        name=body.name,
        password_hash=passwords.hash(body.password),
        role=body.role,
    )
    db.add(user)
    try:
        db.flush()
        audit(db, actor.id, "user.create", user.id)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "E-mail já cadastrado") from None
    return user


@app.get(f"{PREFIX}/users", response_model=list[schemas.UserOut], tags=["Usuários"])
def users(
    actor: User = admin,
    db: Session = Depends(get_db),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    return db.scalars(
        select(User).order_by(User.created_at, User.id).limit(limit).offset(offset)
    ).all()


@app.post(f"{PREFIX}/users/{{user_id}}/deactivate", tags=["Usuários"])
def deactivate(user_id: str, actor: User = admin, db: Session = Depends(get_db)):
    if actor.id == user_id:
        raise HTTPException(409, "Não é permitido desativar a própria conta")
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, "Usuário não encontrado")
    user.active = False
    db.execute(delete(AccessToken).where(AccessToken.user_id == user_id))
    audit(db, actor.id, "user.deactivate", user_id)
    db.commit()
    return {"status": "inactive"}


@app.post(f"{PREFIX}/assets", response_model=schemas.AssetOut, status_code=201, tags=["Ativos"])
def create_asset(body: schemas.AssetCreate, actor: User = admin, db: Session = Depends(get_db)):
    asset = Asset(**body.model_dump())
    db.add(asset)
    db.flush()
    audit(db, actor.id, "asset.create", asset.id)
    db.commit()
    return asset


@app.get(f"{PREFIX}/assets", response_model=list[schemas.AssetOut], tags=["Ativos"])
def assets(
    user: User = reader,
    db: Session = Depends(get_db),
    kind: schemas.Kind | None = None,
    status: str | None = Query(None, pattern="^(online|offline|unknown)$"),
    search: str | None = Query(None, max_length=200),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    query = select(Asset)
    if kind:
        query = query.where(Asset.kind == kind)
    if status:
        query = query.where(Asset.status == status)
    if search:
        query = query.where(Asset.name.icontains(search, autoescape=True))
    return db.scalars(query.order_by(Asset.created_at, Asset.id).limit(limit).offset(offset)).all()


@app.get(f"{PREFIX}/assets/{{asset_id}}", response_model=schemas.AssetOut, tags=["Ativos"])
def get_asset(asset_id: str, user: User = reader, db: Session = Depends(get_db)):
    return asset_or_404(db, asset_id)


@app.patch(f"{PREFIX}/assets/{{asset_id}}", response_model=schemas.AssetOut, tags=["Ativos"])
def patch_asset(
    asset_id: str, body: schemas.AssetPatch, actor: User = technician, db: Session = Depends(get_db)
):
    asset = asset_or_404(db, asset_id)
    for key, value in body.model_dump(exclude_unset=True).items():
        setattr(asset, key, value)
    audit(db, actor.id, "asset.update", asset.id)
    db.commit()
    return asset


@app.post(f"{PREFIX}/assets/{{asset_id}}/agent-token", tags=["Agentes"])
def agent_token(asset_id: str, actor: User = admin, db: Session = Depends(get_db)):
    asset = asset_or_404(db, asset_id)
    if asset.kind not in ("computer", "server"):
        raise HTTPException(422, "Token de agente disponível apenas para computadores e servidores")
    raw = secrets.token_urlsafe(48)
    credential = db.get(AgentCredential, asset_id)
    if credential:
        credential.digest = digest(raw)
    else:
        db.add(AgentCredential(asset_id=asset_id, digest=digest(raw)))
    asset.monitored = True
    audit(db, actor.id, "agent.token.rotate", asset_id)
    db.commit()
    return {
        "asset_id": asset_id,
        "token": raw,
        "message": "Guarde o token; será exibido apenas uma vez",
    }


@app.post(f"{PREFIX}/assets/{{asset_id}}/agent-token/revoke", status_code=204, tags=["Agentes"])
def revoke_agent(asset_id: str, actor: User = admin, db: Session = Depends(get_db)):
    asset_or_404(db, asset_id)
    db.execute(delete(AgentCredential).where(AgentCredential.asset_id == asset_id))
    audit(db, actor.id, "agent.token.revoke", asset_id)
    db.commit()
    return Response(status_code=204)


@app.post(f"{PREFIX}/agent/telemetry", status_code=202, tags=["Agentes"])
def telemetry(
    body: schemas.Telemetry,
    credential: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
):
    agent = (
        db.scalar(
            select(AgentCredential).where(
                AgentCredential.digest == digest(credential.credentials),
            )
        )
        if credential
        else None
    )
    if not agent:
        raise HTTPException(401, "Token de agente inválido")
    asset = asset_or_404(db, agent.asset_id)
    values = body.model_dump(exclude_none=True)
    if not values:
        raise HTTPException(422, "Informe ao menos uma métrica")
    record_telemetry(db, asset, values)
    db.commit()
    return {"status": "accepted", "asset_id": asset.id}


@app.post(f"{PREFIX}/agent/inventory", status_code=202, tags=["Agentes"])
def agent_inventory(
    body: schemas.AgentInventory,
    credential: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
):
    agent = (
        db.scalar(
            select(AgentCredential).where(
                AgentCredential.digest == digest(credential.credentials),
            )
        )
        if credential
        else None
    )
    if not agent:
        raise HTTPException(401, "Token de agente inválido")
    asset = asset_or_404(db, agent.asset_id)
    values = body.model_dump(exclude_none=True)
    asset.hostname = values.pop("hostname")
    if "serial_number" in values:
        asset.serial_number = values.pop("serial_number")
    asset.details = {**asset.details, "inventory": values}
    db.commit()
    return {"status": "accepted", "asset_id": asset.id}


@app.get(f"{PREFIX}/assets/{{asset_id}}/metrics", tags=["Monitoramento"])
def metrics(
    asset_id: str,
    user: User = reader,
    db: Session = Depends(get_db),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
):
    asset_or_404(db, asset_id)
    return db.scalars(
        select(Metric)
        .where(Metric.asset_id == asset_id)
        .order_by(Metric.created_at.desc(), Metric.id)
        .limit(limit)
        .offset(offset)
    ).all()


@app.get(f"{PREFIX}/alerts", response_model=list[schemas.AlertOut], tags=["Monitoramento"])
def alerts(
    user: User = reader,
    db: Session = Depends(get_db),
    state: str | None = Query(None, pattern="^(open|acknowledged|resolved)$"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    query = select(Alert)
    if state:
        query = query.where(Alert.state == state)
    return db.scalars(
        query.order_by(Alert.opened_at.desc(), Alert.id).limit(limit).offset(offset)
    ).all()


@app.post(
    f"{PREFIX}/alerts/{{alert_id}}/acknowledge",
    response_model=schemas.AlertOut,
    tags=["Monitoramento"],
)
def acknowledge(alert_id: str, actor: User = technician, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(404, "Alerta não encontrado")
    if alert.state == "resolved":
        raise HTTPException(409, "Alerta já resolvido")
    alert.state = "acknowledged"
    audit(db, actor.id, "alert.acknowledge", alert.id)
    db.commit()
    return alert


@app.post(f"{PREFIX}/monitoring/evaluate", tags=["Monitoramento"])
def evaluate(actor: User = technician, db: Session = Depends(get_db)):
    count = evaluate_stale(db)
    audit(db, actor.id, "monitoring.evaluate")
    db.commit()
    return {"offline_assets": count}


@app.get(f"{PREFIX}/dashboard", tags=["Monitoramento"])
def dashboard(user: User = reader, db: Session = Depends(get_db)):
    asset_counts = dict(db.execute(select(Asset.status, func.count()).group_by(Asset.status)).all())
    return {
        "assets": sum(asset_counts.values()),
        "status": asset_counts,
        "by_kind": dict(db.execute(select(Asset.kind, func.count()).group_by(Asset.kind)).all()),
        "active_alerts": db.scalar(
            select(func.count()).select_from(Alert).where(Alert.state != "resolved")
        ),
        "directory_entries": db.scalar(select(func.count()).select_from(DirectoryEntry)),
        "generated_at": now(),
    }


@app.get(f"{PREFIX}/integrations", tags=["Integrações"])
def integrations(user: User = admin):
    return [{"provider": p, "configured": configured(p, get_settings())} for p in PROVIDERS]


@app.post(f"{PREFIX}/integrations/{{provider}}/sync", tags=["Integrações"])
def sync(provider: str, actor: User = admin, db: Session = Depends(get_db)):
    if provider not in PROVIDERS:
        raise HTTPException(404, "Integração não encontrada")
    try:
        return run_sync(db, provider, actor.id)
    except IntegrationError as exc:
        raise HTTPException(409, str(exc)) from None


@app.get(f"{PREFIX}/integrations/runs", tags=["Integrações"])
def runs(
    user: User = admin,
    db: Session = Depends(get_db),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    return db.scalars(
        select(IntegrationRun)
        .order_by(IntegrationRun.started_at.desc(), IntegrationRun.id)
        .limit(limit)
        .offset(offset)
    ).all()


@app.get(f"{PREFIX}/directory", tags=["Diretórios"])
def directory(
    user: User = technician,
    db: Session = Depends(get_db),
    source: str | None = Query(None, pattern="^(google|ad)$"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    query = select(DirectoryEntry)
    if source:
        query = query.where(DirectoryEntry.source == source)
    return db.scalars(
        query.order_by(DirectoryEntry.name, DirectoryEntry.id).limit(limit).offset(offset)
    ).all()


@app.post(f"{PREFIX}/assets/{{asset_id}}/remote-binding", tags=["Suporte remoto"])
def remote_binding(
    asset_id: str, body: schemas.RemoteBinding, actor: User = admin, db: Session = Depends(get_db)
):
    asset = asset_or_404(db, asset_id)
    if asset.kind not in ("computer", "server"):
        raise HTTPException(422, "Suporte remoto exige computador ou servidor")
    asset.details = {**asset.details, "remote_device_id": body.device_id}
    audit(db, actor.id, "remote.bind", asset_id)
    db.commit()
    return {"status": "bound"}


@app.post(f"{PREFIX}/assets/{{asset_id}}/remote-sessions", status_code=201, tags=["Suporte remoto"])
def request_remote(
    asset_id: str,
    body: schemas.RemoteRequest,
    actor: User = technician,
    db: Session = Depends(get_db),
):
    asset = asset_or_404(db, asset_id)
    if not get_settings().remote_support_url_template or not asset.details.get("remote_device_id"):
        raise HTTPException(409, "Configure o portal de suporte e o identificador do dispositivo")
    session = RemoteSession(
        asset_id=asset_id,
        requested_by=actor.id,
        reason=body.reason,
        device_id=asset.details["remote_device_id"],
        expires_at=now() + timedelta(minutes=15),
    )
    db.add(session)
    db.flush()
    audit(db, actor.id, "remote.request", session.id)
    db.commit()
    return session


@app.post(f"{PREFIX}/remote-sessions/{{session_id}}/launch", tags=["Suporte remoto"])
def launch_remote(
    session_id: str,
    body: schemas.ConsentRecord,
    actor: User = technician,
    db: Session = Depends(get_db),
):
    session = remote_or_404(db, session_id)
    if actor.id != session.requested_by and actor.role != "admin":
        raise HTTPException(403, "Solicitação pertence a outro técnico")
    if session.state != "requested" or session.expires_at <= now():
        raise HTTPException(409, "Solicitação expirada ou já utilizada")
    template = get_settings().remote_support_url_template
    if not template:
        raise HTTPException(409, "Portal de suporte não configurado")
    session.consent_reference = body.reference
    session.state = "handed_off"
    audit(db, actor.id, "remote.launch", session.id)
    db.commit()
    return {
        "session_id": session.id,
        "url": template.replace("{device_id}", quote(session.device_id, safe="")),
        "message": "Autenticação, consentimento do usuário e conexão são controlados pelo provedor de suporte",
    }


@app.post(f"{PREFIX}/remote-sessions/{{session_id}}/close", tags=["Suporte remoto"])
def close_remote(session_id: str, actor: User = technician, db: Session = Depends(get_db)):
    session = remote_or_404(db, session_id)
    if actor.id != session.requested_by and actor.role != "admin":
        raise HTTPException(403, "Solicitação pertence a outro técnico")
    session.state = "closed"
    session.closed_at = now()
    audit(db, actor.id, "remote.close", session.id)
    db.commit()
    return {
        "status": "closed",
        "message": "Registro encerrado. Encerre a conexão no provedor de suporte.",
    }


@app.get(f"{PREFIX}/remote-sessions", tags=["Suporte remoto"])
def remote_sessions(
    actor: User = technician,
    db: Session = Depends(get_db),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    query = select(RemoteSession)
    if actor.role != "admin":
        query = query.where(RemoteSession.requested_by == actor.id)
    return db.scalars(
        query.order_by(RemoteSession.created_at.desc(), RemoteSession.id)
        .limit(limit)
        .offset(offset)
    ).all()


@app.get(f"{PREFIX}/audit", tags=["Auditoria"])
def audit_events(
    user: User = admin,
    db: Session = Depends(get_db),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    return db.scalars(
        select(AuditEvent)
        .order_by(AuditEvent.created_at.desc(), AuditEvent.id)
        .limit(limit)
        .offset(offset)
    ).all()
