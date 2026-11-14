"""Execute uma réplica do worker. A API não inicia tarefas agendadas implicitamente."""

import argparse
import logging
import signal
import threading
from datetime import timedelta

from sqlalchemy import delete

from app.config import get_settings
from app.db import SessionLocal
from app.integrations import PROVIDERS, configured, run_sync
from app.models import AccessToken, Metric, now
from app.monitoring import evaluate_stale

log = logging.getLogger("central-ti.worker")


def cycle():
    settings = get_settings()
    for provider in PROVIDERS:
        if configured(provider, settings):
            with SessionLocal() as db:
                run = run_sync(db, provider)
                log.info("integration=%s state=%s count=%s", provider, run.state, run.count)
    with SessionLocal() as db:
        offline = evaluate_stale(db)
        db.execute(delete(AccessToken).where(AccessToken.expires_at < now()))
        db.execute(delete(Metric).where(Metric.created_at < now() - timedelta(days=90)))
        db.commit()
        log.info("offline_assets=%s", offline)


def main():
    parser = argparse.ArgumentParser(description="Coleta agendada da Central TI")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    while not stop.is_set():
        try:
            cycle()
        except Exception:
            # Mensagens de bibliotecas externas podem conter credenciais.
            log.error("Falha no ciclo de coleta; verifique banco, migrações e configuração")
            if args.once:
                raise SystemExit(1) from None
        if args.once:
            break
        stop.wait(get_settings().poll_seconds)


if __name__ == "__main__":
    main()
