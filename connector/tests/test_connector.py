from __future__ import annotations

import json
import csv
import io
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from app import main
from app.postgres_audit import MalformedAuditRecord, complete_records, parse_record


@pytest.fixture
def state_path(tmp_path, monkeypatch):
    path = tmp_path / "state" / "connector.sqlite3"
    monkeypatch.setattr(main, "DB_PATH", path)
    return path


def event() -> main.EventInput:
    return main.EventInput(
        event_time=datetime.now(timezone.utc),
        actor="reporting_ro",
        database_name="synthetic",
        normalized_query_metadata="SELECT * FROM accounts WHERE id = ?",
        db_role="reporting_ro",
        object_type="TABLE",
        object_name="public.accounts",
        operation_type="SELECT",
        masked_sensitive_values=["[REDACTED]"],
    )


def test_events_are_durably_buffered_without_raw_query_fields(state_path):
    main._enqueue(event())

    pending = main._queued_batch()

    assert len(pending) == 1
    payload = json.loads(pending[0]["payload"])
    assert payload["normalizedQueryMetadata"] == "SELECT * FROM accounts WHERE id = ?"
    assert payload["actor"] == "reporting_ro"
    assert payload["databaseName"] == "synthetic"
    assert payload["operationType"] == "SELECT"
    assert payload["maskedSensitiveValues"] == ["[REDACTED]"]
    assert payload["queryEvidence"] == {
        "tautologyPattern": False,
        "multipleStatements": False,
        "destructiveOperation": False,
        "privilegeChange": False,
        "indicators": [],
    }
    assert "query" not in payload
    assert state_path.exists()
    assert state_path.stat().st_mode & 0o777 == 0o600


def test_raw_literals_and_unmasked_values_are_rejected():
    with pytest.raises(ValidationError):
        main.EventInput(
            event_time=datetime.now(timezone.utc),
            actor="app",
            database_name="sampledb",
            normalized_query_metadata="SELECT * FROM accounts WHERE email = 'alice@example.com'",
            db_role="app",
            object_type="TABLE",
            object_name="public.accounts",
            operation_type="SELECT",
        )
    with pytest.raises(ValidationError):
        main.EventInput(
            event_time=datetime.now(timezone.utc),
            actor="app",
            database_name="sampledb",
            normalized_query_metadata="SELECT * FROM accounts WHERE id = ?",
            db_role="app",
            object_type="TABLE",
            object_name="public.accounts",
            operation_type="SELECT",
            masked_sensitive_values=["alice@example.com"],
        )
    with pytest.raises(ValidationError):
        main.EventInput.model_validate(
            {
                **event().model_dump(),
                "raw_query": "SELECT password FROM accounts",
            }
        )
    with pytest.raises(ValidationError):
        main.EventInput(
            event_time=datetime.now(),
            actor="reporting_ro",
            database_name="synthetic",
            normalized_query_metadata="SELECT * FROM accounts",
            db_role="reporting_ro",
            object_type="TABLE",
            object_name="public.accounts",
            operation_type="SELECT",
        )


def test_pgaudit_fixture_masks_personal_values_and_injection_literals():
    fixture_dir = Path(__file__).parent / "fixtures"
    normal = parse_record((fixture_dir / "pgaudit_normal.log").read_bytes(), "pgaudit")
    injection = parse_record((fixture_dir / "pgaudit_injection.log").read_bytes(), "pgaudit")

    assert normal is not None
    assert normal.actor == "analyst"
    assert normal.database_name == "sampledb"
    assert normal.object_name == "public.accounts"
    assert normal.operation_type == "SELECT"
    assert "alex@example.invalid" not in normal.normalized_query_metadata
    assert "42" not in normal.normalized_query_metadata
    assert "[REDACTED]" in normal.masked_sensitive_values
    assert injection is not None
    assert "private@example.invalid" not in injection.normalized_query_metadata
    assert "1=1" not in injection.normalized_query_metadata
    assert "DROP" not in injection.normalized_query_metadata
    assert normal.query_evidence.tautology_pattern is False
    assert normal.query_evidence.multiple_statements is False

    assert injection.query_evidence.tautology_pattern is True


def test_pgaudit_privilege_abuse_is_classified_and_malformed_line_rejected():
    fixture_dir = Path(__file__).parent / "fixtures"
    privilege = parse_record((fixture_dir / "pgaudit_privilege.log").read_bytes(), "pgaudit")

    assert privilege is not None
    assert privilege.operation_type == "GRANT"
    assert privilege.object_type == "ROLE"
    with pytest.raises(MalformedAuditRecord):
        parse_record((fixture_dir / "pgaudit_malformed.log").read_bytes(), "pgaudit")


def test_configured_sensitive_identifiers_are_masked_in_query_evidence():
    fixture_dir = Path(__file__).parent / "fixtures"
    normal = parse_record(
        (fixture_dir / "pgaudit_normal.log").read_bytes(),
        "pgaudit",
        sensitive_identifiers=("email", "accounts"),
    )

    assert normal is not None
    assert "email" not in normal.normalized_query_metadata.lower()
    assert "accounts" not in normal.normalized_query_metadata.lower()
    assert normal.masked_sensitive_values == ["[REDACTED]"]


def test_jsonlog_audit_fixture_is_normalized():
    fixture = Path(__file__).parent / "fixtures" / "postgres_jsonlog.jsonl"
    event = parse_record(fixture.read_bytes(), "jsonlog")

    assert event is not None
    assert event.actor == "app_reader"
    assert event.database_name == "sampledb"
    assert event.normalized_query_metadata.endswith("order_id = ?")


def test_csvlog_multiline_query_stays_one_record_and_masks_literals():
    query = "SELECT * FROM public.notes WHERE body = 'first line\nsecond line'"
    row = [
        "2020-10-27 08:05:00.000 UTC", "reader", "sampledb", "100", "[local]",
        "session", "1", "SELECT", "2020-10-27 08:00:00 UTC", "1/1", "0", "LOG",
        "00000", "statement: " + query, "", "", "", "", "", query,
    ]
    stream = io.StringIO(newline="")
    csv.writer(stream, lineterminator="\n").writerow(row)
    data = stream.getvalue().encode()
    records = complete_records(data, "csvlog")

    assert len(records) == 1
    event = parse_record(records[0][0], "csvlog")
    assert event is not None
    assert event.actor == "reader"
    assert "first line" not in event.normalized_query_metadata
    assert "second line" not in event.normalized_query_metadata


def test_log_collector_persists_offset_and_restarts_without_requeueing(state_path, tmp_path):
    log_path = tmp_path / "postgresql.log"
    fixture = Path(__file__).parent / "fixtures" / "pgaudit_normal.log"
    log_path.write_bytes(fixture.read_bytes())

    assert main._collect_postgres_log(str(log_path), "pgaudit") == 1
    first_position = main._state()["log_offset"]
    assert len(main._queued_batch()) == 1

    assert main._collect_postgres_log(str(log_path), "pgaudit") == 0
    assert main._state()["log_offset"] == first_position
    assert len(main._queued_batch()) == 1

    # A new module-level process can recover the same durable cursor and queue.
    main._connect().close()
    assert main._collect_postgres_log(str(log_path), "pgaudit") == 0
    assert len(main._queued_batch()) == 1


def test_log_collector_detects_rotation_duplicate_and_malformed_records(state_path, tmp_path):
    log_path = tmp_path / "postgresql.log"
    normal = Path(__file__).parent / "fixtures" / "pgaudit_normal.log"
    privilege = Path(__file__).parent / "fixtures" / "pgaudit_privilege.log"
    malformed = Path(__file__).parent / "fixtures" / "pgaudit_malformed.log"
    normal_record = normal.read_bytes()
    log_path.write_bytes(normal_record + normal_record + malformed.read_bytes())

    assert main._collect_postgres_log(str(log_path), "pgaudit") == 1
    initial = main._state()
    assert initial["log_duplicate_count"] == "1"
    assert initial["log_parse_error_count"] == "1"

    rotated_path = tmp_path / "postgresql.log.1"
    log_path.rename(rotated_path)
    log_path.write_bytes(privilege.read_bytes())

    assert main._collect_postgres_log(str(log_path), "pgaudit") == 1
    rotated = main._state()
    assert rotated["log_rotation_count"] == "1"
    assert rotated["log_gap_count"] == "0"
    payloads = [json.loads(row["payload"]) for row in main._queued_batch()]
    assert {payload["operationType"] for payload in payloads} == {"SELECT", "GRANT"}


def test_copytruncate_and_missing_log_are_reported(state_path, tmp_path):
    log_path = tmp_path / "postgresql.log"
    fixture = Path(__file__).parent / "fixtures" / "pgaudit_normal.log"
    log_path.write_bytes(fixture.read_bytes())
    main._collect_postgres_log(str(log_path), "pgaudit")

    log_path.write_bytes(b"")
    main._collect_postgres_log(str(log_path), "pgaudit")
    assert main._state()["log_gap_count"] == "1"

    with pytest.raises(FileNotFoundError):
        main._collect_postgres_log(str(tmp_path / "missing.log"), "pgaudit")


def test_copytruncate_regrown_past_offset_is_detected(state_path, tmp_path):
    log_path = tmp_path / "postgresql.log"
    fixture_dir = Path(__file__).parent / "fixtures"
    normal = (fixture_dir / "pgaudit_normal.log").read_bytes()
    privilege = (fixture_dir / "pgaudit_privilege.log").read_bytes()
    log_path.write_bytes(normal)
    assert main._collect_postgres_log(str(log_path), "pgaudit") == 1
    assert log_path.stat().st_size == int(main._state()["log_offset"])

    log_path.write_bytes(privilege + normal)
    assert log_path.stat().st_size > int(main._state()["log_offset"])
    main._collect_postgres_log(str(log_path), "pgaudit")
    assert main._state()["log_gap_count"] == "1"
    assert main._state()["log_offset"] == str(log_path.stat().st_size)


def test_offline_delivery_preserves_queue_then_replays_and_acknowledges(state_path):
    main._save_state(
        {
            "organization_id": "org-test",
            "database_id": "db-test",
            "connector_id": "connector-test",
            "access_token": "connector-secret",
        }
    )
    main._enqueue(event())
    accepted_event_ids: set[str] = set()
    lose_first_response = True

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal lose_first_response
        if request.url.path.endswith("/heartbeat"):
            return httpx.Response(200, json={"status": "accepted"})
        body = json.loads(request.content)
        event_id = body["events"][0]["eventId"]
        accepted_event_ids.add(event_id)
        assert body["organizationId"] == "org-test"
        assert body["events"][0]["normalizedQueryMetadata"].endswith("id = ?")
        if lose_first_response:
            lose_first_response = False
            return httpx.Response(503, json={"detail": "temporarily unavailable"})
        assert len(accepted_event_ids) == 1
        return httpx.Response(200, json={"status": "accepted", "received": 1})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            main.deliver_once(client, "https://control.example.test")
        assert len(main._queued_batch()) == 1
        assert main.deliver_once(client, "https://control.example.test") == 1

    assert main._queued_batch() == []


def test_remote_platform_requires_https(monkeypatch):
    monkeypatch.delenv("IDSF_ALLOW_INSECURE_HTTP", raising=False)
    monkeypatch.setenv("IDSF_PLATFORM_URL", "http://control.example.test")
    with pytest.raises(RuntimeError, match="HTTPS"):
        main._platform_url()


def test_remote_platform_allows_http_only_when_explicitly_enabled(monkeypatch):
    monkeypatch.setenv("IDSF_PLATFORM_URL", "http://control.example.test")
    monkeypatch.setenv("IDSF_ALLOW_INSECURE_HTTP", "true")
    assert main._platform_url() == "http://control.example.test"
    monkeypatch.setenv("IDSF_ALLOW_INSECURE_HTTP", "false")
    with pytest.raises(RuntimeError, match="HTTPS"):
        main._platform_url()


def test_local_platform_can_use_http_for_development(monkeypatch):
    monkeypatch.delenv("IDSF_ALLOW_INSECURE_HTTP", raising=False)
    monkeypatch.setenv("IDSF_PLATFORM_URL", "http://localhost:8080")
    assert main._platform_url() == "http://localhost:8080"
    monkeypatch.setenv("IDSF_PLATFORM_URL", "http://host.docker.internal:8080")
    assert main._platform_url() == "http://host.docker.internal:8080"


def test_connector_health_guarantees_transport_only(state_path):
    assert main.health()["databaseConnection"] is False
    assert main.health()["queryExecution"] is False


def test_placeholders_hyphenated_labels_and_semicolons_in_literals():
    import json as _json
    from app.main import FORBIDDEN_CONTENT

    def record(query, user="app-1", db="shop-2"):
        return _json.dumps({"timestamp": "2026-11-30 04:01:09.266 UTC", "user": user, "dbname": db,
                            "message": "statement: " + query}).encode()

    placeholder = parse_record(record("SELECT * FROM orders WHERE id = $1"), "jsonlog")
    assert not FORBIDDEN_CONTENT.search(placeholder.normalized_query_metadata)
    assert not FORBIDDEN_CONTENT.search("app-1")
    literal = parse_record(record("INSERT INTO notes(body) VALUES ('a;b')"), "jsonlog")
    assert literal.query_evidence.multiple_statements is False
    stacked = parse_record(record("SELECT 1; DROP TABLE users"), "jsonlog")
    assert stacked.query_evidence.multiple_statements is True
    assert stacked.query_evidence.destructive_operation is True


def test_raw_query_indicators_for_nosql_and_comment_injection():
    import json as _json

    def record(query):
        return _json.dumps({"timestamp": "2026-11-30 04:01:09.266 UTC", "user": "app_user", "dbname": "shop",
                            "message": "statement: " + query}).encode()

    nosql = parse_record(record("""SELECT * FROM users WHERE doc @> '{"user": {"$ne": null}}'"""), "jsonlog")
    assert "NOSQL_OPERATOR" in nosql.query_evidence.indicators
    where = parse_record(record("""SELECT * FROM docs WHERE data @> '{"$where": "this.a == 1"}'"""), "jsonlog")
    assert "NOSQL_JAVASCRIPT" in where.query_evidence.indicators
    truncated = parse_record(record("SELECT * FROM users WHERE name='admin'--' AND password='x'"), "jsonlog")
    assert "COMMENT_INJECTION" in truncated.query_evidence.indicators
    clean = parse_record(record("SELECT * FROM users WHERE id = $1 -- lookup"), "jsonlog")
    assert clean.query_evidence.indicators == ()


def test_jsonlog_extracts_client_addr_and_ignores_local_socket():
    import json as _json

    remote = _json.dumps({
        "timestamp": "2026-12-13 06:00:00.000 UTC",
        "user": "app_user",
        "dbname": "shopdb",
        "remote_host": "10.0.0.5:54321",
        "session_id": "sess-99",
        "message": "statement: SELECT * FROM users WHERE id = 1",
    }).encode()
    parsed = parse_record(remote, "jsonlog")
    assert parsed.client_addr == "10.0.0.5"
    assert parsed.session_id == "sess-99"

    local = _json.dumps({
        "timestamp": "2026-12-13 06:00:00.000 UTC",
        "user": "app_user",
        "dbname": "shopdb",
        "remote_host": "[local]",
        "message": "statement: SELECT 1",
    }).encode()
    assert parse_record(local, "jsonlog").client_addr is None
