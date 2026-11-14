import hashlib
import secrets
from datetime import timedelta

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pwdlib import PasswordHash
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db
from app.models import AccessToken, AuditEvent, User, now

passwords = PasswordHash.recommended()
bearer = HTTPBearer(auto_error=False)
# Hash constante garante verificação Argon2 também para contas inexistentes.
dummy_hash = passwords.hash(secrets.token_urlsafe(32))


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def issue_token(db: Session, user: User) -> tuple[str, object]:
    raw = secrets.token_urlsafe(48)
    expires = now() + timedelta(hours=get_settings().token_hours)
    db.add(AccessToken(digest=digest(raw), user_id=user.id, expires_at=expires))
    return raw, expires


def current_user(
    credential: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    token = db.get(AccessToken, digest(credential.credentials)) if credential else None
    user = db.get(User, token.user_id) if token and token.expires_at > now() else None
    if not user or not user.active:
        raise HTTPException(401, "Autenticação necessária", headers={"WWW-Authenticate": "Bearer"})
    return user


def require(*roles: str):
    def dependency(user: User = Depends(current_user)):
        if user.role not in roles:
            raise HTTPException(403, "Permissão insuficiente")
        return user

    return dependency


def audit(db: Session, actor: str | None, action: str, target: str | None = None):
    db.add(AuditEvent(actor_id=actor, action=action, target_id=target))
