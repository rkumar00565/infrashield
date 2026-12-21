"""Core data models: assets, rules, findings."""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field, field_validator


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NOT_TESTED = "NOT_TESTED"


class FindingState(str, Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    APPROVED = "approved_for_remediation"
    IN_PROGRESS = "in_progress"
    FIXED_PENDING_RETEST = "fixed_pending_retest"
    RESOLVED = "verified_resolved"
    ACCEPTED_RISK = "accepted_risk"
    REOPENED = "reopened"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Asset(BaseModel):
    """A managed host. Passwordless auth only: key, SSH certificate or agent."""

    id: str
    name: str = ""
    host: str
    port: int = Field(22, ge=1, le=65535)
    username: str = "infrashield"
    auth: Literal["key", "cert", "agent"] = "key"
    key_path: str | None = None
    cert_path: str | None = None
    jump_host: str | None = None
    fix_username: str = "infrashield-fix"   # separate, normally disabled, remediation account
    fix_key_path: str | None = None
    environment: str = "unknown"
    groups: list[str] = Field(default_factory=list)
    roles: list[str] = Field(default_factory=list)
    host_key: str | None = None  # pinned OpenSSH public key, set via `trust`
    host_key_fingerprint: str | None = None

    @field_validator("id")
    @classmethod
    def _safe_id(cls, v: str) -> str:
        if not v or not all(c.isalnum() or c in "-_." for c in v):
            raise ValueError("id must be alphanumeric, '-', '_' or '.'")
        return v

    @field_validator("host")
    @classmethod
    def _safe_host(cls, v: str) -> str:
        if not v or v.startswith("-") or any(c.isspace() for c in v):
            raise ValueError("invalid host")
        return v


class Cluster(BaseModel):
    """A Kubernetes cluster scanned through its API with a read-only kubeconfig."""

    id: str
    name: str = ""
    kubeconfig: str  # path only; credentials are never stored in the inventory
    context: str | None = None
    environment: str = "unknown"
    groups: list[str] = Field(default_factory=list)
    fix_kubeconfig: str | None = None  # optional separate WRITE credential, only used by the Kubernetes fix flow

    @field_validator("id")
    @classmethod
    def _safe_id(cls, v: str) -> str:
        if not v or not all(c.isalnum() or c in "-_." for c in v):
            raise ValueError("id must be alphanumeric, '-', '_' or '.'")
        return v


class Rule(BaseModel):
    id: str
    title: str
    category: str
    severity: Severity
    version: int = 1
    applies_to: dict[str, str] = Field(default_factory=dict)
    check: str  # name of a registered check function
    expected: dict = Field(default_factory=dict)
    references: list[str] = Field(default_factory=list)
    remediation_role: str | None = None
    reversibility: Literal["reversible", "partial", "manual"] = "manual"


class Finding(BaseModel):
    asset_id: str
    rule_id: str
    rule_version: int = 1
    status: Status
    severity: Severity
    title: str
    component: str = ""
    actual: str = ""
    expected: str = ""
    evidence: str = ""  # must be redacted before storage
    state: FindingState = FindingState.OPEN
    observed_at: datetime = Field(default_factory=utcnow)
    tool: str = "infrashield"
