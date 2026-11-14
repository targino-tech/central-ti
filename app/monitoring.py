from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Alert, Asset, Metric, now


def set_alert(db: Session, asset: Asset, code: str, triggered: bool, message: str):
    alert = db.scalar(select(Alert).where(Alert.asset_id == asset.id, Alert.code == code))
    if triggered:
        if alert is None:
            db.add(Alert(asset_id=asset.id, code=code, severity="warning", message=message))
        else:
            if alert.state == "resolved":
                alert.opened_at = now()
                alert.state = "open"
            alert.resolved_at = None
            alert.message = message
    elif alert and alert.state != "resolved":
        alert.state = "resolved"
        alert.resolved_at = now()


def record_telemetry(db: Session, asset: Asset, values: dict):
    settings = get_settings()
    asset.monitored = True
    asset.last_seen = now()
    asset.status = "online"
    db.add(Metric(asset_id=asset.id, values=values))
    set_alert(db, asset, "offline", False, "Sem comunicação com o ativo")
    for key, threshold, low in [
        ("cpu_percent", settings.cpu_threshold, False),
        ("memory_percent", settings.memory_threshold, False),
        ("disk_percent", settings.disk_threshold, False),
        ("toner_percent", settings.toner_threshold, True),
    ]:
        value = values.get(key)
        if value is not None:
            triggered = value <= threshold if low else value >= threshold
            set_alert(db, asset, key, triggered, f"{key}: {value:.1f}% (limite {threshold:.1f}%)")


def evaluate_stale(db: Session) -> int:
    cutoff = now() - timedelta(minutes=get_settings().stale_minutes)
    assets = db.scalars(select(Asset).where(Asset.monitored.is_(True)))
    count = 0
    for asset in assets:
        if (asset.last_seen or asset.created_at) < cutoff:
            asset.status = "offline"
            set_alert(db, asset, "offline", True, "Sem comunicação no intervalo configurado")
            count += 1
    return count
