from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone

STRING_LITERAL = re.compile(r"""(?i)(?:[eE])?'(?:''|\\.|[^'])*'""")
DOLLAR_LITERAL = re.compile(
    r"\$(?P<tag>[A-Za-z_][A-Za-z0-9_]*)?\$.*?\$(?P=tag)\$", re.DOTALL
)
DOUBLE_QUOTED = re.compile(r'"(?:""|[^"])*"')
SENSITIVE_ASSIGNMENT = re.compile(
    r"""(?i)\b(password|passwd|secret|token|api[_-]?key|authorization)\s*[:=]\s*([^,\s;]+)"""
)
EMAIL = re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", re.IGNORECASE)
LONG_VALUE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z0-9_+/=-]{32,}(?![A-Za-z0-9_])")
UUID_VALUE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
NUMBER = re.compile(r"(?<![A-Za-z0-9_$])[-+]?\d+(?:\.\d+)?(?![A-Za-z0-9_])")
COMMENT = re.compile(r"/\*.*?\*/|--[^\r\n]*", re.DOTALL)
AUDIT_MESSAGE = re.compile(r"\bAUDIT:\s*(?P<payload>.*)$", re.IGNORECASE)
PREFIX_ACTOR_DATABASE = re.compile(r"(?P<actor>[^\s@]+)@(?P<database>[^\s]+)")
OPERATION = re.compile(
    r"\b(SELECT|INSERT|UPDATE|DELETE|MERGE|TRUNCATE|CREATE|ALTER|DROP|GRANT|REVOKE|"
    r"COMMENT|COPY|CALL|DO|SET|RESET|VACUUM|ANALYZE|REFRESH|EXPLAIN)\b",
    re.IGNORECASE,
)
MAX_AUDIT_RECORD_BYTES = 1_000_000
MAX_CSV_RECORD_LINES = 100

@dataclass(frozen=True)
class QueryEvidence:
    tautology_pattern: bool = False
    multiple_statements: bool = False
    destructive_operation: bool = False
    privilege_change: bool = False
    indicators: tuple[str, ...] = ()

@dataclass(frozen=True)
class NormalizedAuditEvent:
    event_time: datetime
    actor: str
    database_name: str
    db_role: str
    object_type: str
    object_name: str
    operation_type: str
    normalized_query_metadata: str
    masked_sensitive_values: list[str]
    query_evidence: QueryEvidence = QueryEvidence()
    client_addr: str | None = None
    session_id: str | None = None


class MalformedAuditRecord(ValueError):
    pass


def parse_record(
    record: bytes, log_format: str, sensitive_identifiers: tuple[str, ...] = ()
) -> NormalizedAuditEvent | None:
    if len(record) > MAX_AUDIT_RECORD_BYTES:
        raise MalformedAuditRecord("audit record exceeds the configured size limit")
    try:
        text = record.decode("utf-8").strip("\r\n")
    except UnicodeDecodeError as error:
        raise MalformedAuditRecord("record is not valid UTF-8") from error
    if not text.strip():
        return None

    if log_format == "pgaudit":
        return _parse_text_audit(text, sensitive_identifiers)
    if log_format == "csvlog":
        return _parse_csv_log(text, sensitive_identifiers)
    if log_format == "jsonlog":
        return _parse_json_log(text, sensitive_identifiers)
    raise ValueError(f"Unsupported PostgreSQL log format: {log_format}")


def _parse_text_audit(text: str, sensitive_identifiers: tuple[str, ...]) -> NormalizedAuditEvent | None:
    audit = AUDIT_MESSAGE.search(text)
    if not audit:
        return None
    actor_database = PREFIX_ACTOR_DATABASE.search(text[: audit.start()])
    if not actor_database:
        raise MalformedAuditRecord("pgaudit prefix must include actor@database")
    event_time = _parse_timestamp(text[: audit.start()].split()[0:3])
    fields = _csv_fields(audit.group("payload"))
    if len(fields) < 8 or fields[0].upper() not in {"SESSION", "OBJECT"}:
        raise MalformedAuditRecord("pgaudit audit payload has an unsupported shape")
    return _make_event(
        event_time,
        actor_database.group("actor"),
        actor_database.group("database"),
        fields[4],
        fields[5],
        fields[6],
        fields[7],
        sensitive_identifiers,
    )


def _parse_csv_log(text: str, sensitive_identifiers: tuple[str, ...]) -> NormalizedAuditEvent | None:
    row = _csv_fields(text)
    if len(row) < 20:
        raise MalformedAuditRecord("PostgreSQL csvlog record has too few fields")
    event_time = _parse_timestamp(row[0])
    actor, database_name = row[1], row[2]
    message = row[13]
    audit = AUDIT_MESSAGE.search(message)
    if audit:
        fields = _csv_fields(audit.group("payload"))
        if len(fields) < 8 or fields[0].upper() not in {"SESSION", "OBJECT"}:
            raise MalformedAuditRecord("pgaudit csvlog payload has an unsupported shape")
        query = fields[7] or row[19] or _statement_from_message(message)
        return _make_event(
            event_time, actor, database_name, fields[4], fields[5], fields[6], query, sensitive_identifiers
        )
    query = row[19] or _statement_from_message(message)
    if not query:
        return None
    operation, object_type, object_name = _query_metadata(query)
    client_addr = _safe_client_addr(row[4] if len(row) > 4 else None)
    session_id = _safe_session_id(row[3] if len(row) > 3 else None)
    return _make_event(
        event_time, actor, database_name, operation, object_type, object_name, query, sensitive_identifiers,
        client_addr=client_addr, session_id=session_id,
    )


def _parse_json_log(text: str, sensitive_identifiers: tuple[str, ...]) -> NormalizedAuditEvent | None:
    try:
        record = json.loads(text)
    except json.JSONDecodeError as error:
        raise MalformedAuditRecord("PostgreSQL jsonlog record is invalid JSON") from error
    if not isinstance(record, dict):
        raise MalformedAuditRecord("PostgreSQL jsonlog record must be an object")
    event_time = _parse_timestamp(record.get("timestamp") or record.get("log_time"))
    actor = record.get("user") or record.get("user_name")
    database_name = record.get("dbname") or record.get("database_name")
    message = str(record.get("message") or "")
    client_addr = _safe_client_addr(record.get("remote_host") or record.get("client_addr"))
    session_id = _safe_session_id(record.get("session_id"))
    audit = AUDIT_MESSAGE.search(message)
    if audit:
        fields = _csv_fields(audit.group("payload"))
        if len(fields) < 8 or fields[0].upper() not in {"SESSION", "OBJECT"}:
            raise MalformedAuditRecord("pgaudit jsonlog payload has an unsupported shape")
        query = fields[7] or record.get("query") or record.get("statement") or ""
        return _make_event(
            event_time, actor, database_name, fields[4], fields[5], fields[6], str(query), sensitive_identifiers,
            client_addr=client_addr, session_id=session_id,
        )
    query = record.get("query") or record.get("statement") or _statement_from_message(message)
    if not query:
        return None
    operation, object_type, object_name = _query_metadata(str(query))
    return _make_event(
        event_time, actor, database_name, operation, object_type, object_name, str(query), sensitive_identifiers,
        client_addr=client_addr, session_id=session_id,
    )
NOSQL_OPERATOR = re.compile(
    r"""(?ix)
    ["']?\$(?:ne|eq|gt|gte|lt|lte|in|nin|regex|where|or|and|nor|not|exists|expr|function|accumulator|elemMatch|all|size|mod|text)["']?\s*:
    """
)
NOSQL_JAVASCRIPT = re.compile(
    r"""(?ix)
    \$where\b
    | \bdb\.\w+\.(?:find|findOne|aggregate|insert\w*|update\w*|delete\w*|remove|mapReduce|drop)\s*\(
    | ;\s*return\s+(?:true|1)\b
    | \|\|\s*['"]?1['"]?\s*==\s*['"]?1
    | \bthis\.\w+\s*(?:==|!=|\.match\()
    | (?<![A-Za-z_])sleep\s*\(\s*\d+
    """
)
COMMENT_TRUNCATION = re.compile(
    r"""(?ix)
    '\s*\)?\s*(?:--|\#|/\*)[^\r\n]*['"]
    | '\s*(?:OR|AND)\s+.*?(?:--|\#|/\*)\s*$
    """
)


def _detect_indicators(query: str) -> tuple[str, ...]:
    """Indicators that literal masking would otherwise hide from the backend."""
    found: list[str] = []
    if NOSQL_OPERATOR.search(query):
        found.append("NOSQL_OPERATOR")
    if NOSQL_JAVASCRIPT.search(query):
        found.append("NOSQL_JAVASCRIPT")
    if COMMENT_TRUNCATION.search(query):
        found.append("COMMENT_INJECTION")
    return tuple(found)


def _detect_query_evidence(query: str, operation: str) -> dict:
    without_comments = COMMENT.sub(" ", query)

    tautology_pattern = any(
        match.group("left").strip().lower()
        == match.group("right").strip().lower()
        for match in re.finditer(
            r"""(?ix)
            \b(?:OR|AND)\b\s+
            \(?\s*
            (?P<left>'[^']*'|"[^"]*"|[A-Za-z_][\w.]*|[-+]?\d+)
            \s*=\s*
            (?P<right>'[^']*'|"[^"]*"|[A-Za-z_][\w.]*|[-+]?\d+)
            \s*\)?
            """,
            without_comments,
        )
    )

    # Split on ';' only outside string literals so values such as 'a;b' are not counted as statements.
    structural = re.sub(r"'(?:[^']|'')*'", "''", without_comments)
    structural = re.sub(r"\$([A-Za-z_]*)\$.*?\$\1\$", "''", structural, flags=re.S)
    statements = [statement.strip() for statement in structural.split(";") if statement.strip()]
    leading = {operation.upper(), *(st.split(None, 1)[0].upper() for st in statements)}

    return {
        "tautology_pattern": tautology_pattern,
        "multiple_statements": len(statements) > 1,
        "destructive_operation": bool(leading & {"DROP", "TRUNCATE"}),
        "privilege_change": bool(leading & {"GRANT", "REVOKE"}),
        "indicators": _detect_indicators(query),
    }

def _make_event(
    event_time: datetime,
    actor: object,
    database_name: object,
    operation: object,
    object_type: object,
    object_name: object,
    query: object,
    sensitive_identifiers: tuple[str, ...] = (),
    client_addr: str | None = None,
    session_id: str | None = None,
) -> NormalizedAuditEvent:
    if not isinstance(actor, str) or not actor.strip():
        raise MalformedAuditRecord("database actor is missing")
    if not isinstance(database_name, str) or not database_name.strip():
        raise MalformedAuditRecord("database name is missing")
    if not isinstance(query, str) or not query.strip():
        raise MalformedAuditRecord("query evidence is missing")
    operation_name = _safe_label(str(operation or "UNKNOWN"), 32).upper()
    object_type_name = _safe_label(str(object_type or "UNKNOWN"), 64).upper()
    object_name_value = _safe_label(str(object_name or "UNKNOWN"), 256)
    normalized, redacted = normalize_query(query, sensitive_identifiers)
    if not normalized:
        raise MalformedAuditRecord("query evidence is empty after normalization")
    actor_value = _safe_label(actor, 128)
    database_value = _safe_label(database_name, 128)
    return NormalizedAuditEvent(
        event_time=event_time,
        actor=actor_value,
        database_name=database_value,
        db_role=actor_value,
        object_type=object_type_name,
        object_name=object_name_value,
        operation_type=operation_name,
        normalized_query_metadata=normalized,
        masked_sensitive_values=["[REDACTED]"] if redacted else [],
        query_evidence=QueryEvidence(**_detect_query_evidence(query, operation_name)),
        client_addr=client_addr,
        session_id=session_id,
    )


def normalize_query(query: str, sensitive_identifiers: tuple[str, ...] = ()) -> tuple[str, bool]:
    text = query
    redacted = False

    def replace(_: re.Match[str]) -> str:
        nonlocal redacted
        redacted = True
        return "?"

    for pattern in (SENSITIVE_ASSIGNMENT, STRING_LITERAL, DOLLAR_LITERAL, DOUBLE_QUOTED, EMAIL, LONG_VALUE, UUID_VALUE, NUMBER):
        text = pattern.sub(replace, text)
    for identifier in sensitive_identifiers:
        if identifier:
            text = re.sub(
                rf"(?<![A-Za-z0-9_$]){re.escape(identifier)}(?![A-Za-z0-9_$])",
                replace,
                text,
                flags=re.IGNORECASE,
            )
    text = COMMENT.sub(" ", text)
    text = " ".join(text.split())[:512].strip()
    return text, redacted


def complete_records(data: bytes, log_format: str) -> list[tuple[bytes, int]]:
    if log_format != "csvlog":
        records: list[tuple[bytes, int]] = []
        start = 0
        while True:
            end = data.find(b"\n", start)
            if end < 0:
                if len(data) - start > MAX_AUDIT_RECORD_BYTES:
                    records.append((data[start:], len(data)))
                break
            records.append((data[start : end + 1], end + 1))
            start = end + 1
        if len(data) - start > MAX_AUDIT_RECORD_BYTES:
            records.append((data[start:], len(data)))
        return records

    records = []
    start = 0
    quoted = False
    index = 0
    while index < len(data):
        current = data[index]
        if current == ord('"'):
            if quoted and index + 1 < len(data) and data[index + 1] == ord('"'):
                index += 2
                continue
            quoted = not quoted
        elif current == ord("\n") and not quoted:
            records.append((data[start : index + 1], index + 1))
            start = index + 1
        index += 1
        if quoted and (
            index - start > MAX_AUDIT_RECORD_BYTES
            or data[start:index].count(b"\n") > MAX_CSV_RECORD_LINES
        ):
            end = data.find(b"\n", index)
            if end < 0:
                records.append((data[start:], len(data)))
                return records
            records.append((data[start : end + 1], end + 1))
            start = end + 1
            index = start
            quoted = False
    if len(data) - start > MAX_AUDIT_RECORD_BYTES:
        records.append((data[start:], len(data)))
    return records


def _csv_fields(text: str) -> list[str]:
    try:
        reader = csv.reader(io.StringIO(text, newline=""), strict=True)
        row = next(reader)
    except (csv.Error, StopIteration) as error:
        raise MalformedAuditRecord("CSV audit record is malformed") from error
    physical_lines = text.count("\n") + (0 if text.endswith("\n") else 1)
    if reader.line_num != physical_lines:
        raise MalformedAuditRecord("CSV audit record contains trailing fields")
    return row


def _parse_timestamp(value: object) -> datetime:
    if isinstance(value, list):
        value = " ".join(str(part) for part in value)
    if not isinstance(value, str) or not value.strip():
        raise MalformedAuditRecord("audit timestamp is missing")
    timestamp = value.strip()
    if timestamp.endswith(" UTC"):
        timestamp = timestamp[:-4] + "+00:00"
    if timestamp.endswith("Z"):
        timestamp = timestamp[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(timestamp)
    except ValueError as error:
        raise MalformedAuditRecord("audit timestamp is invalid") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _statement_from_message(message: str) -> str:
    match = re.search(r"\bstatement:\s*(.*)$", message, re.IGNORECASE | re.DOTALL)
    return match.group(1).strip() if match else ""


def _query_metadata(query: str) -> tuple[str, str, str]:
    operation_match = OPERATION.search(COMMENT.sub(" ", query))
    operation = operation_match.group(1).upper() if operation_match else "OTHER"
    object_type = "UNKNOWN"
    object_name = "UNKNOWN"
    match = re.search(
        r"\b(FROM|JOIN|INTO|UPDATE|TABLE|FUNCTION|SCHEMA|ON(?:\s+(TABLE|FUNCTION|SCHEMA))?)\s+"
        r"((?:[A-Za-z_][A-Za-z0-9_$]*\.)?[A-Za-z_][A-Za-z0-9_$]*)",
        query,
        re.IGNORECASE,
    )
    if match:
        object_name = match.group(3)
        lead = match.group(1).upper()
        object_type = match.group(2).upper() if match.group(2) else (
            lead if lead in {"FUNCTION", "SCHEMA"} else "TABLE"
        )
    return operation, object_type, object_name


def _safe_label(value: str, maximum: int) -> str:
    value = value.strip()
    if not value or len(value) > maximum or EMAIL.search(value) or LONG_VALUE.search(value):
        return "[REDACTED]"
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        return "[REDACTED]"
    return value


def _safe_client_addr(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or text == "[local]":
        return None
    if text.count(":") == 1 and "." in text:
        text = text.split(":", 1)[0]
    if len(text) > 64 or not re.fullmatch(r"[A-Za-z0-9.:/_-]+", text):
        return None
    return text


def _safe_session_id(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > 128 or not re.fullmatch(r"[A-Za-z0-9._:-]+", text):
        return None
    return text
