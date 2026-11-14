import argparse
import getpass

from sqlalchemy import select

from app.db import SessionLocal
from app.models import User
from app.schemas import UserCreate
from app.security import audit, passwords


def main():
    parser = argparse.ArgumentParser(description="Administração local da Central TI")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("create-admin", "reset-password"):
        option = sub.add_parser(command)
        option.add_argument("--email", required=True)
        if command == "create-admin":
            option.add_argument("--name", required=True)
    args = parser.parse_args()
    password = getpass.getpass("Senha (mínimo 12 caracteres): ")
    if password != getpass.getpass("Confirme a senha: "):
        parser.error("Senhas diferentes")
    try:
        body = UserCreate(
            email=args.email,
            name=getattr(args, "name", "Administrador"),
            password=password,
            role="admin",
        )
    except ValueError:
        parser.error("Informe e-mail válido, nome e senha entre 12 e 1024 caracteres")
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == body.email.strip().lower()))
        if args.command == "create-admin":
            if user:
                parser.error("E-mail já cadastrado")
            user = User(
                email=body.email.strip().lower(),
                name=body.name,
                password_hash=passwords.hash(body.password),
                role="admin",
            )
            db.add(user)
            db.flush()
            audit(db, user.id, "user.create.local", user.id)
        else:
            from sqlalchemy import delete

            from app.models import AccessToken

            if not user:
                parser.error("Usuário não encontrado")
            user.password_hash = passwords.hash(body.password)
            db.execute(delete(AccessToken).where(AccessToken.user_id == user.id))
            audit(db, user.id, "user.password.reset.local", user.id)
        db.commit()
    print("Operação concluída")


if __name__ == "__main__":
    main()
