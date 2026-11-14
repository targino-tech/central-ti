from datetime import datetime
from ipaddress import ip_address
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Role = Literal["admin", "technician", "viewer"]
Kind = Literal["printer", "access_point", "computer", "server", "switch", "domain", "other"]


class Output(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Login(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=1024)


class UserCreate(BaseModel):
    email: str = Field(min_length=3, max_length=254, pattern=r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
    name: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=12, max_length=1024)
    role: Role = "viewer"


class UserOut(Output):
    id: str
    email: str
    name: str
    role: str
    active: bool


class AssetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)
    kind: Kind
    hostname: str | None = Field(default=None, max_length=254)
    ip_address: str | None = None
    serial_number: str | None = Field(default=None, max_length=200)
    owner_email: str | None = Field(default=None, max_length=254)
    location: str | None = Field(default=None, max_length=200)

    @field_validator("ip_address")
    @classmethod
    def valid_ip(cls, value):
        return str(ip_address(value)) if value else None


class AssetPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=200)
    owner_email: str | None = Field(default=None, max_length=254)
    location: str | None = Field(default=None, max_length=200)

    @field_validator("name")
    @classmethod
    def non_null_name(cls, value):
        if value is None:
            raise ValueError("Nome não pode ser nulo")
        return value


class AssetOut(Output):
    id: str
    name: str
    kind: str
    hostname: str | None
    ip_address: str | None
    serial_number: str | None
    owner_email: str | None
    location: str | None
    source: str
    status: str
    monitored: bool
    details: dict
    last_seen: datetime | None


class Telemetry(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cpu_percent: float | None = Field(default=None, ge=0, le=100, allow_inf_nan=False)
    memory_percent: float | None = Field(default=None, ge=0, le=100, allow_inf_nan=False)
    disk_percent: float | None = Field(default=None, ge=0, le=100, allow_inf_nan=False)
    toner_percent: float | None = Field(default=None, ge=0, le=100, allow_inf_nan=False)
    uptime_seconds: float | None = Field(default=None, ge=0, allow_inf_nan=False)


class AgentInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hostname: str = Field(min_length=1, max_length=254)
    serial_number: str | None = Field(default=None, max_length=200)
    os_name: str = Field(min_length=1, max_length=200)
    os_version: str = Field(min_length=1, max_length=100)
    manufacturer: str | None = Field(default=None, max_length=200)
    model: str | None = Field(default=None, max_length=200)
    total_memory_bytes: int | None = Field(default=None, ge=0)
    cpu_name: str | None = Field(default=None, max_length=200)


class AlertOut(Output):
    id: str
    asset_id: str
    code: str
    severity: str
    message: str
    state: str
    opened_at: datetime
    resolved_at: datetime | None


class RemoteRequest(BaseModel):
    reason: str = Field(min_length=10, max_length=1000)


class RemoteBinding(BaseModel):
    device_id: str = Field(min_length=1, max_length=200, pattern=r"^[a-zA-Z0-9_-]+$")


class ConsentRecord(BaseModel):
    reference: str = Field(min_length=10, max_length=1000)
