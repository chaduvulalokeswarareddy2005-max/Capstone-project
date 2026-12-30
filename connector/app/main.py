"""Customer-side IDSF outbound connector with local PostgreSQL log collection."""

from __future__ import annotations

import json
import hashlib
import logging
import os
import re
import secrets
import sqlite3
import threading
import uuid
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, field_validator

from .postgres_audit import MalformedAuditRecord, NormalizedAuditEvent, complete_records, parse_record

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
logger = logging.getLogger("idsf.connector")
VERSION = os.getenv("IDSF_CONNECTOR_VERSION", "0.2.0")
DB_PATH = Path(os.getenv("IDSF_STATE_PATH", "/var/lib/idsf/connector.sqlite3"))
POLL_SECONDS = max(5, int(os.getenv("IDSF_POLL_SECONDS", "30")))
LOG_POLL_SECONDS = max(1, int(os.getenv("IDSF_LOG_POLL_SECONDS", "2")))
MAX_BATCH = 100
MAX_LOG_READ_BYTES = 8 * 1024 * 1024
FORBIDDEN_CONTENT = re.compile(
    r"""'[^']{1,}'|"(?:[^"]{1,})"|\$\$.*?\$\$|"""
    r"""(?<![A-Za-z0-9_$-])\d+(?:\.\d+)?(?![A-Za-z0-9_])|"""
    r"""[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|"""
    r"""\b(?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*[^?;\s]+""",
    re.IGNORECASE,
)


def _required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"Required connector setting {name} is missing")
    return value


def _platform_url() -> str:
    value = _required("IDSF_PLATFORM_URL").rstrip("/")
    parsed = urlparse(value)
    allow_insecure = os.getenv("IDSF_ALLOW_INSECURE_HTTP", "false").strip().lower() == "true"
    if (
        parsed.scheme != "https"
        and parsed.hostname not in {"localhost", "127.0.0.1", "host.docker.internal"}
        and not allow_insecure
    ):
        raise RuntimeError(
            "IDSF_PLATFORM_URL must use HTTPS except for localhost/127.0.0.1/host.docker.internal or when IDSF_ALLOW_INSECURE_HTTP=true"
        )
    if not parsed.netloc:
        raise RuntimeError("IDSF_PLATFORM_URL must be an absolute URL")
    return value
class QueryEvidenceInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tautology_pattern: bool = False
    multiple_statements: bool = False
    destructive_operation: bool = False
    privilege_change: bool = False
    indicators: list[str] = Field(default_factory=list, max_length=16)

    @field_validator("indicators")
    @classmethod
    def indicators_are_codes(cls, value: list[str]) -> list[str]:
        for code in value:
            if not re.fullmatch(r"[A-Z_]{3,40}", code):
                raise ValueError("indicator codes must be upper-case identifiers")
        return value

class EventInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_time: datetime
    normalized_query_metadata: str = Field(min_length=1, max_length=2000)
    actor: str = Field(min_length=1, max_length=128)
    database_name: str = Field(min_length=1, max_length=128)
    db_role: str = Field(min_length=1, max_length=128)
    object_type: str = Field(min_length=1, max_length=64)
    object_name: str = Field(min_length=1, max_length=256)
    operation_type: str = Field(min_length=1, max_length=32)
    masked_sensitive_values: list[str] = Field(default_factory=list, max_length=32)
    query_evidence: QueryEvidenceInput = Field(default_factory=QueryEvidenceInput)
    client_addr: str | None = Field(default=None, max_length=64)
    session_id: str | None = Field(default=None, max_length=128)

    @field_validator("event_time")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("event_time must include a timezone")
        if value.astimezone(timezone.utc) > datetime.now(timezone.utc) + timedelta(minutes=5):
            raise ValueError("event_time cannot be more than five minutes in the future")
        return value

    @field_validator(
        "actor", "database_name", "db_role", "object_type", "object_name", "operation_type"
    )
    @classmethod
    def reject_sensitive_labels(cls, value: str) -> str:
        if not value.strip() or FORBIDDEN_CONTENT.search(value):
            raise ValueError("metadata labels must be non-empty and must not contain raw values")
        return value

    @field_validator("normalized_query_metadata")
    @classmethod
    def reject_raw_sensitive_metadata(cls, value: str) -> str:
        if FORBIDDEN_CONTENT.search(value):
            raise ValueError("metadata must be normalized and must not contain raw values")
        return value

    @field_validator("db_role")
    @classmethod
    def reject_sensitive_role_metadata(cls, value: str) -> str:
        if FORBIDDEN_CONTENT.search(value):
            raise ValueError("role metadata contains an unmasked value")
        return value

    @field_validator("masked_sensitive_values")
    @classmethod
    def require_redaction_markers(cls, values: list[str]) -> list[str]:
        if any(value != "[REDACTED]" for value in values):
            raise ValueError("sensitive values must be represented by [REDACTED]")
        return values


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(DB_PATH.parent, 0o700)
    connection = sqlite3.connect(DB_PATH, timeout=10)
    os.chmod(DB_PATH, 0o600)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=FULL")
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS connector_state (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS event_queue (
            id TEXT PRIMARY KEY,
            payload TEXT NOT NULL,
            queued_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS seen_log_events (
            fingerprint TEXT PRIMARY KEY,
            seen_at TEXT NOT NULL
        );
        """
    )
    return connection


@contextmanager
def _database():
    connection = _connect()
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def _state() -> dict[str, str]:
    with _database() as connection:
        return {row["key"]: row["value"] for row in connection.execute("SELECT key, value FROM connector_state")}


def _save_state(items: dict[str, str]) -> None:
    with _database() as connection:
        connection.executemany(
            "INSERT INTO connector_state(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            items.items(),
        )


def _event_payload(event: EventInput, event_id: str) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "eventId": event_id,
        "eventTime": event.event_time.astimezone(timezone.utc).isoformat(),
        "actor": event.actor,
        "databaseName": event.database_name,
        "normalizedQueryMetadata": event.normalized_query_metadata,
        "dbRole": event.db_role,
        "objectType": event.object_type,
        "objectName": event.object_name,
        "operationType": event.operation_type,
        "maskedSensitiveValues": event.masked_sensitive_values,
        "queryEvidence": {
            "tautologyPattern": event.query_evidence.tautology_pattern,
            "multipleStatements": event.query_evidence.multiple_statements,
            "destructiveOperation": event.query_evidence.destructive_operation,
            "privilegeChange": event.query_evidence.privilege_change,
            "indicators": list(event.query_evidence.indicators),
        },
    }
    if event.client_addr:
        payload["clientAddr"] = event.client_addr
    if event.session_id:
        payload["sessionId"] = event.session_id
    return payload


def _sensitive_identifiers() -> tuple[str, ...]:
    return tuple(
        identifier.strip()
        for identifier in os.getenv("IDSF_SENSITIVE_IDENTIFIERS", "").split(",")
        if identifier.strip()
    )


def _log_anchor(path: Path, offset: int) -> str:
    anchor_length = min(offset, 4096)
    with path.open("rb") as log_file:
        log_file.seek(offset - anchor_length)
        anchor = log_file.read(anchor_length)
    return hashlib.sha256(anchor).hexdigest()


def _enqueue(event: EventInput, event_id: str | None = None) -> str:
    event_id = event_id or str(uuid.uuid4())
    payload = _event_payload(event, event_id)
    with _database() as connection:
        connection.execute(
            "INSERT INTO event_queue(id, payload, queued_at) VALUES(?, ?, ?)",
            (event_id, json.dumps(payload, separators=(",", ":")), datetime.now(timezone.utc).isoformat()),
        )
    return event_id


def _collect_postgres_log(log_path: str, log_format: str) -> int:
    if log_format not in {"pgaudit", "csvlog", "jsonlog"}:
        raise ValueError("IDSF_POSTGRES_LOG_FORMAT must be pgaudit, csvlog, or jsonlog")
    path = Path(log_path)
    current_stat = path.stat()
    if not path.is_file():
        raise OSError("configured PostgreSQL log path is not a regular file")

    state = _state()
    configured_path = str(path.resolve())
    old_device = state.get("log_device")
    old_inode = state.get("log_inode")
    offset = int(state.get("log_offset", "0"))
    source = path
    source_stat = current_stat
    gaps = int(state.get("log_gap_count", "0"))
    rotations = int(state.get("log_rotation_count", "0"))
    configuration_changes = int(state.get("log_configuration_change_count", "0"))
    previous_path = state.get("log_configured_path")
    previous_format = state.get("log_format")

    configuration_changed = bool(
        (previous_path and previous_path != configured_path)
        or (previous_format and previous_format != log_format)
    )
    if configuration_changed:
        configuration_changes += 1
    if previous_path and previous_path != configured_path:
        if offset < int(state.get("log_file_size", "0")):
            gaps += 1
        offset = 0
    elif old_device is not None and old_inode is not None:
        identity_changed = (int(old_device), int(old_inode)) != (
            current_stat.st_dev,
            current_stat.st_ino,
        )
        if identity_changed:
            rotations += 1
            previous_size = int(state.get("log_file_size", "0"))
            candidates = []
            for candidate in path.parent.iterdir():
                try:
                    candidate_stat = candidate.stat()
                except OSError:
                    continue
                if (
                    candidate.is_file()
                    and not candidate.is_symlink()
                    and (candidate_stat.st_dev, candidate_stat.st_ino)
                    == (int(old_device), int(old_inode))
                ):
                    candidates.append((candidate, candidate_stat))
            if candidates:
                candidate, candidate_stat = candidates[0]
                if offset < candidate_stat.st_size:
                    source, source_stat = candidate, candidate_stat
                else:
                    source = path
                    source_stat = current_stat
                    offset = 0
            else:
                if offset < previous_size:
                    gaps += 1
                offset = 0
                source = path
                source_stat = current_stat
        elif current_stat.st_size < offset:
            gaps += 1
            offset = 0

    if (source_stat.st_dev, source_stat.st_ino) != (
        int(old_device) if old_device is not None else source_stat.st_dev,
        int(old_inode) if old_inode is not None else source_stat.st_ino,
    ):
        offset = 0
    if offset > source_stat.st_size:
        gaps += 1
        offset = 0
    elif (
        offset > 0
        and state.get("log_anchor")
        and old_device is not None
        and old_inode is not None
        and (source_stat.st_dev, source_stat.st_ino) == (int(old_device), int(old_inode))
        and _log_anchor(source, offset) != state["log_anchor"]
    ):
        gaps += 1
        offset = 0

    read_offset = offset
    with source.open("rb") as log_file:
        log_file.seek(read_offset)
        data = log_file.read(MAX_LOG_READ_BYTES)

    records = complete_records(data, log_format)
    next_offset = offset
    emitted = 0
    parse_errors = int(state.get("log_parse_error_count", "0"))
    duplicate_count = int(state.get("log_duplicate_count", "0"))
    last_event_time = state.get("last_event_time", "")

    for raw, record_end in records:
        next_offset = read_offset + record_end
        try:
            parsed = parse_record(raw, log_format, _sensitive_identifiers())
            if parsed is None:
                offset = next_offset
                continue
            event = EventInput(
                event_time=parsed.event_time,
                actor=parsed.actor,
                database_name=parsed.database_name,
                normalized_query_metadata=parsed.normalized_query_metadata,
                db_role=parsed.db_role,
                object_type=parsed.object_type,
                object_name=parsed.object_name,
                operation_type=parsed.operation_type,
                masked_sensitive_values=parsed.masked_sensitive_values,
                client_addr=parsed.client_addr,
                session_id=parsed.session_id,
                query_evidence={
                    "tautology_pattern": parsed.query_evidence.tautology_pattern,
                    "multiple_statements": parsed.query_evidence.multiple_statements,
                    "destructive_operation": parsed.query_evidence.destructive_operation,
                    "privilege_change": parsed.query_evidence.privilege_change,
                    "indicators": list(parsed.query_evidence.indicators),
                },
            )
        except MalformedAuditRecord:
            parse_errors += 1
            offset = next_offset
            continue
        except ValidationError:
            parse_errors += 1
            offset = next_offset
            continue

        fingerprint = hashlib.sha256(raw.rstrip(b"\r\n")).hexdigest()
        event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, fingerprint))
        with _database() as connection:
            existing = connection.execute(
                "SELECT 1 FROM seen_log_events WHERE fingerprint = ?", (fingerprint,)
            ).fetchone()
            if existing:
                duplicate_count += 1
            else:
                connection.execute(
                    "INSERT INTO seen_log_events(fingerprint, seen_at) VALUES(?, ?)",
                    (fingerprint, datetime.now(timezone.utc).isoformat()),
                )
                connection.execute(
                    "INSERT OR IGNORE INTO event_queue(id, payload, queued_at) VALUES(?, ?, ?)",
                    (
                        event_id,
                        json.dumps(_event_payload(event, event_id), separators=(",", ":")),
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )
                emitted += 1
        last_event_time = event.event_time.astimezone(timezone.utc).isoformat()
        offset = next_offset

    # Keep the old inode cursor until its remaining bytes have been consumed.
    cursor_at_current = (source_stat.st_dev, source_stat.st_ino) == (
        current_stat.st_dev,
        current_stat.st_ino,
    )
    if cursor_at_current:
        cursor_device, cursor_inode = current_stat.st_dev, current_stat.st_ino
        cursor_size = current_stat.st_size
        cursor_name = path.name
    else:
        cursor_device, cursor_inode = source_stat.st_dev, source_stat.st_ino
        cursor_size = source_stat.st_size
        cursor_name = source.name
    anchor = _log_anchor(source, offset)

    _save_state(
        {
            "log_configured_path": configured_path,
            "log_format": log_format,
            "log_device": str(cursor_device),
            "log_inode": str(cursor_inode),
            "log_offset": str(offset),
            "log_anchor": anchor,
            "log_file_size": str(cursor_size),
            "log_file_name": cursor_name,
            "log_gap_count": str(gaps),
            "log_rotation_count": str(rotations),
            "log_configuration_change_count": str(configuration_changes),
            "log_parse_error_count": str(parse_errors),
            "log_duplicate_count": str(duplicate_count),
            "last_event_time": last_event_time,
            "last_log_error": "",
        }
    )
    return emitted


def _log_collection_loop(stop: threading.Event) -> None:
    log_path = os.getenv("IDSF_POSTGRES_LOG_PATH", "").strip()
    log_format = os.getenv("IDSF_POSTGRES_LOG_FORMAT", "").strip().lower()
    if not log_path:
        return
    log_root = Path(os.getenv("IDSF_POSTGRES_LOG_MOUNT", "/var/log/postgres")).resolve()
    configured_log = Path(log_path).resolve()
    if not configured_log.is_relative_to(log_root):
        _save_state({"last_log_error": "LogPathOutsideReadOnlyMount"})
        logger.error("Configured PostgreSQL log path is outside the read-only mount")
        return
    while not stop.is_set():
        try:
            _collect_postgres_log(log_path, log_format)
        except (OSError, RuntimeError, ValueError, sqlite3.Error) as error:
            _save_state({"last_log_error": type(error).__name__})
            logger.warning("PostgreSQL log collection deferred (%s)", type(error).__name__)
        stop.wait(LOG_POLL_SECONDS)


def _queued_batch(limit: int = MAX_BATCH) -> list[sqlite3.Row]:
    with _database() as connection:
        return list(connection.execute("SELECT id, payload FROM event_queue ORDER BY queued_at LIMIT ?", (limit,)))


def _acknowledge(ids: list[str]) -> None:
    if not ids:
        return
    with _database() as connection:
        connection.executemany("DELETE FROM event_queue WHERE id = ?", ((event_id,) for event_id in ids))


def _enroll(client: httpx.Client, platform: str, enrollment_token: str) -> dict[str, str]:
    response = client.post(
        f"{platform}/api/connectors/enroll",
        json={"enrollmentToken": enrollment_token, "version": VERSION},
    )
    if response.status_code != 200:
        raise RuntimeError(f"Connector enrollment rejected with HTTP {response.status_code}")
    result = response.json()
    _save_state(
        {
            "organization_id": result["organizationId"],
            "database_id": result["databaseId"],
            "connector_id": result["connectorId"],
            "access_token": result["accessToken"],
            "enrolled_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    return _state()


def deliver_once(client: httpx.Client, platform: str) -> int:
    state = _state()
    if not state.get("access_token"):
        raise RuntimeError("Connector has not enrolled")
    headers = {"Authorization": f"Bearer {state['access_token']}"}
    identity = {
        "organizationId": state["organization_id"],
        "databaseId": state["database_id"],
        "connectorId": state["connector_id"],
    }
    heartbeat = client.post(
        f"{platform}/api/connectors/heartbeat",
        headers=headers,
        json={**identity, "version": VERSION, **_monitoring_health(state)},
    )
    if heartbeat.status_code in {401, 403}:
        raise RuntimeError(f"Connector authentication rejected with HTTP {heartbeat.status_code}")
    heartbeat.raise_for_status()
    pending = _queued_batch()
    if not pending:
        return 0
    events = [json.loads(row["payload"]) for row in pending]
    response = client.post(
        f"{platform}/api/connectors/events",
        headers=headers,
        json={**identity, "version": VERSION, "events": events},
    )
    if response.status_code in {401, 403}:
        raise RuntimeError(f"Connector authentication rejected with HTTP {response.status_code}")
    response.raise_for_status()
    _acknowledge([row["id"] for row in pending])
    return len(pending)


def rotate_once(client: httpx.Client, platform: str) -> None:
    state = _state()
    if not state.get("access_token") or not state.get("connector_id"):
        raise RuntimeError("Connector has not enrolled")
    response = client.post(
        f"{platform}/api/connectors/rotate",
        headers={"Authorization": f"Bearer {state['access_token']}"},
    )
    if response.status_code in {401, 403}:
        raise RuntimeError(f"Connector authentication rejected with HTTP {response.status_code}")
    response.raise_for_status()
    _save_state({"access_token": response.json()["accessToken"], "credential_rotated_at": datetime.now(timezone.utc).isoformat()})


def _delivery_loop(stop: threading.Event) -> None:
    try:
        platform = _platform_url()
        timeout = httpx.Timeout(60.0, connect=5.0)
        with httpx.Client(timeout=timeout) as client:
            while not stop.is_set():
                try:
                    state = _state()
                    if not state.get("access_token"):
                        enrollment_token = _required("IDSF_ENROLLMENT_TOKEN")
                        _enroll(client, platform, enrollment_token)
                        logger.info("Connector enrollment completed")
                    delivered = deliver_once(client, platform)
                    _save_state({"last_outbound_error": ""})
                    if delivered:
                        logger.info("Delivered %d metadata events", delivered)
                except (httpx.HTTPError, RuntimeError) as error:
                    _save_state({"last_outbound_error": type(error).__name__})
                    logger.warning("Outbound delivery deferred (%s)", type(error).__name__)
                stop.wait(POLL_SECONDS)
    except RuntimeError as error:
        _save_state({"last_outbound_error": type(error).__name__})
        logger.error("Connector initialization failed (%s)", type(error).__name__)


def _local_ingest_token() -> str:
    return _required("IDSF_LOCAL_INGEST_TOKEN")


def _monitoring_health(state: dict[str, str] | None = None) -> dict[str, Any]:
    state = state or _state()
    errors = int(state.get("log_parse_error_count", "0"))
    gaps = int(state.get("log_gap_count", "0"))
    status = "DEGRADED" if (
        state.get("last_log_error") or state.get("last_outbound_error") or errors or gaps
    ) else "MONITORING" if state.get("log_file_name") else "CONNECTED"
    return {
        "monitoringStatus": status,
        "lastLogFile": state.get("log_file_name"),
        "lastLogOffset": int(state.get("log_offset", "0")),
        "lastEventAt": state.get("last_event_time") or None,
        "parseErrors": errors,
        "logGaps": gaps,
        "duplicateEvents": int(state.get("log_duplicate_count", "0")),
        "configurationChanges": int(state.get("log_configuration_change_count", "0")),
    }


@asynccontextmanager
async def lifespan(_: FastAPI):
    _connect().close()
    stop = threading.Event()
    worker = threading.Thread(target=_delivery_loop, args=(stop,), name="idsf-outbound", daemon=True)
    log_worker = threading.Thread(
        target=_log_collection_loop, args=(stop,), name="idsf-postgres-log", daemon=True
    )
    worker.start()
    log_worker.start()
    try:
        yield
    finally:
        stop.set()
        worker.join(timeout=3)
        log_worker.join(timeout=3)


app = FastAPI(title="IDSF Customer Connector", version=VERSION, lifespan=lifespan)


@app.get("/health")
def health() -> dict[str, Any]:
    state = _state()
    with _database() as connection:
        queued = connection.execute("SELECT COUNT(*) FROM event_queue").fetchone()[0]
    error = state.get("last_outbound_error") or None
    log_error = state.get("last_log_error") or None
    metrics = _monitoring_health(state)
    status = "ERROR" if log_error and not state.get("connector_id") else (
        "PENDING_ENROLLMENT" if not state.get("connector_id") else metrics["monitoringStatus"]
    )
    return {
        "status": status,
        "version": VERSION,
        "queuedEvents": queued,
        "lastOutboundError": error,
        "lastLogError": log_error,
        "lastEventTime": state.get("last_event_time") or None,
        "lastLogPosition": {
            "file": state.get("log_file_name"),
            "offset": int(state.get("log_offset", "0")),
            "size": int(state.get("log_file_size", "0")),
        } if state.get("log_file_name") else None,
        "logParseErrors": int(state.get("log_parse_error_count", "0")),
        "logDuplicates": int(state.get("log_duplicate_count", "0")),
        "logGaps": int(state.get("log_gap_count", "0")),
        "logRotations": int(state.get("log_rotation_count", "0")),
        "logConfigurationChanges": int(state.get("log_configuration_change_count", "0")),
        "outboundOnly": True,
        "databaseConnection": False,
        "queryExecution": False,
    }


def _authorized_local(authorization: str) -> None:
    expected = _local_ingest_token()
    supplied = authorization.removeprefix("Bearer ").strip()
    if not secrets.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Local connector authentication failed")


class EnrollmentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enrollment_token: SecretStr = Field(min_length=16, max_length=128)


@app.post("/v1/events", status_code=202)
def enqueue_event(event: EventInput, authorization: str = Header(default="")) -> dict[str, str]:
    _authorized_local(authorization)
    return {"eventId": _enqueue(event), "status": "queued"}


@app.post("/admin/re-enroll")
def re_enroll_connector(
    request: EnrollmentInput, authorization: str = Header(default="")
) -> dict[str, str]:
    _authorized_local(authorization)
    try:
        with httpx.Client(timeout=httpx.Timeout(15.0, connect=5.0)) as client:
            _enroll(client, _platform_url(), request.enrollment_token.get_secret_value())
    except (httpx.HTTPError, RuntimeError, ValueError, KeyError) as error:
        logger.warning("Connector re-enrollment failed (%s)", type(error).__name__)
        raise HTTPException(status_code=502, detail="Connector re-enrollment failed")
    return {"status": "enrolled"}


@app.post("/admin/rotate")
def rotate_connector_credential(authorization: str = Header(default="")) -> dict[str, str]:
    _authorized_local(authorization)
    try:
        with httpx.Client(timeout=httpx.Timeout(15.0, connect=5.0)) as client:
            rotate_once(client, _platform_url())
    except (httpx.HTTPError, RuntimeError, ValueError, KeyError) as error:
        logger.warning("Connector credential rotation failed (%s)", type(error).__name__)
        raise HTTPException(status_code=502, detail="Credential rotation failed; connector retained its current credential")
    return {"status": "rotated"}
