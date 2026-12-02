"""Persistent alert identity, triage, timelines, and local exports."""

import csv
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import sqlite3

from minisoc.rules import DetectionRule, SequenceRule, SingleEventRule
from minisoc.storage import _check_supported_version, fetch_events


STATUSES = frozenset({"new", "in_progress", "escalated", "closed"})
DISPOSITIONS = frozenset({
    "undetermined", "true_positive", "false_positive", "benign_positive",
})
TRANSITIONS = {
    "new": {"in_progress", "escalated", "closed"},
    "in_progress": {"escalated", "closed"},
    "escalated": {"in_progress", "closed"},
    "closed": {"in_progress"},
}


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _digest(value):
    return sha256(_canonical(value).encode("utf-8")).hexdigest()


def _utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def effective_rule_config(rule):
    """Return fields that affect matches, alert severity, or source validation."""
    if not isinstance(rule, (DetectionRule, SequenceRule, SingleEventRule)):
        raise TypeError("rule must be a validated MiniSOC rule.")
    data = asdict(rule)
    for field in ("name", "description", "false_positives", "mitre_attack", "attack_metadata"):
        data.pop(field, None)
    return data


def rule_config_fingerprint(rule):
    return _digest(effective_rule_config(rule))


def _evidence(alert):
    if alert["rule_id"] == "DET-001":
        refs = alert["evidence"]
    elif alert["rule_id"] == "DET-002":
        refs = [*alert["failed_events"], alert["success_event"]]
    else:
        refs = [alert["evidence"]]
    identities = [(ref["source"], ref["event_identifier"]) for ref in refs]
    if not refs or len(identities) != len(set(identities)):
        raise ValueError("Alert evidence must contain distinct source-scoped events.")
    return sorted(refs, key=lambda ref: (
        ref["source"], ref["event_identifier"]
    ))


def _identity_context(alert):
    rule_id = alert["rule_id"]
    if rule_id == "DET-001":
        return alert["group_by"]
    if rule_id == "DET-002":
        return alert["correlation"]
    if rule_id == "DET-003":
        return {"host": alert["host"], "new_account": alert["new_account"]}
    if rule_id == "DET-004":
        return {"host": alert["host"], "target_group": alert["target_group"],
                "member": alert["member"]}
    return {"host": alert["host"], "actor": alert["actor"],
            "provider": alert.get("provider"), "channel": alert.get("channel")}


def alert_fingerprint(alert, rule):
    """Hash rule semantics, stable evidence identities, and correlation context."""
    if alert["rule_id"] != rule.rule_id:
        raise ValueError("Alert rule_id does not match the supplied rule.")
    return _digest({
        "rule_id": rule.rule_id,
        "rule_config_fingerprint": rule_config_fingerprint(rule),
        "evidence": [
            {"source": ref["source"], "event_identifier": ref["event_identifier"]}
            for ref in _evidence(alert)
        ],
        "context": _identity_context(alert),
    })


def _connect(db_path, *, write=False):
    mode = "rw" if write else "ro"
    uri = Path(db_path).resolve().as_uri() + f"?mode={mode}"
    conn = sqlite3.connect(uri, uri=True)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        if conn.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise RuntimeError("SQLite foreign key enforcement is unavailable.")
        _check_supported_version(conn)
        conn.row_factory = sqlite3.Row
        return conn
    except Exception:
        conn.close()
        raise


def _account(alert):
    if alert["rule_id"] == "DET-003":
        return alert["new_account"]["user"]
    if alert["rule_id"] == "DET-004":
        return alert["member"].get("name") or alert["member"].get("sid")
    if alert["rule_id"] == "DET-005":
        return alert["actor"].get("user") or alert["actor"].get("sid")
    return alert.get("user")


def persist_alerts(db_path, alerts, rules):
    """Atomically insert exact new alerts and their event evidence."""
    rule_by_id = {rule.rule_id: rule for rule in rules}
    if len(rule_by_id) != len(rules):
        raise ValueError("Duplicate rule IDs are not allowed.")
    conn = _connect(db_path, write=True)
    new_count = existing_count = 0
    try:
        conn.execute("BEGIN IMMEDIATE")
        for alert in alerts:
            rule = rule_by_id.get(alert["rule_id"])
            if rule is None:
                raise ValueError(f"No rule supplied for {alert['rule_id']}.")
            fingerprint = alert_fingerprint(alert, rule)
            alert_id = "ALR-" + fingerprint
            config_fingerprint = rule_config_fingerprint(rule)
            now = _utc_now()
            start = alert.get("start_time", alert.get("timestamp"))
            end = alert.get("end_time", alert.get("timestamp"))
            if not start or not end:
                raise ValueError("Alert must contain occurrence timestamps.")
            cursor = conn.execute("""
                INSERT INTO alerts (
                    alert_id, alert_fingerprint, rule_id, rule_name,
                    rule_config_fingerprint, severity, host, account,
                    event_time_start, event_time_end, created_at, updated_at,
                    detection_context_json, mitre_attack_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(alert_fingerprint) DO NOTHING
            """, (
                alert_id, fingerprint, alert["rule_id"], alert["rule_name"],
                config_fingerprint, alert["severity"], alert.get("host"),
                _account(alert), start, end, now, now,
                _canonical(alert), _canonical({
                    "technique_ids": alert.get("mitre_attack", []),
                    "metadata": alert.get("attack_metadata", []),
                }),
            ))
            if cursor.rowcount == 0:
                existing_count += 1
                continue
            new_count += 1
            for ordinal, ref in enumerate(_evidence(alert)):
                conn.execute("""
                    INSERT INTO alert_evidence
                    (alert_id, ordinal, source, event_identifier, event_time)
                    VALUES (?, ?, ?, ?, ?)
                """, (alert_id, ordinal, ref["source"],
                      ref["event_identifier"], ref["timestamp"]))
        conn.commit()
        return {"matched": len(alerts), "new": new_count, "existing": existing_count}
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _alert_document(conn, row, *, with_activity=False):
    result = dict(row)
    result["detection_context"] = json.loads(result.pop("detection_context_json"))
    result["mitre_attack"] = json.loads(result.pop("mitre_attack_json"))
    result["evidence"] = [dict(item) for item in conn.execute("""
        SELECT ordinal, source, event_identifier, event_time
        FROM alert_evidence WHERE alert_id = ? ORDER BY ordinal
    """, (result["alert_id"],))]
    if with_activity:
        result["activity"] = [dict(item) for item in conn.execute("""
            SELECT activity_id, action, previous_value, new_value, note, created_at
            FROM alert_activity WHERE alert_id = ? ORDER BY activity_id
        """, (result["alert_id"],))]
    return result


def list_alerts(db_path, *, severity=None, rule_id=None, status=None,
                disposition=None):
    filters = {"severity": severity, "rule_id": rule_id,
               "status": status, "disposition": disposition}
    if severity is not None and severity not in ("low", "medium", "high", "critical"):
        raise ValueError("Invalid severity filter.")
    if status is not None and status not in STATUSES:
        raise ValueError("Invalid status filter.")
    if disposition is not None and disposition not in DISPOSITIONS:
        raise ValueError("Invalid disposition filter.")
    if rule_id is not None and (not isinstance(rule_id, str) or not rule_id.strip()):
        raise ValueError("Invalid rule_id filter.")
    clauses = [f"{key} = ?" for key, value in filters.items() if value is not None]
    params = [value for value in filters.values() if value is not None]
    query = "SELECT * FROM alerts"
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY event_time_start, rule_id, alert_id"
    conn = _connect(db_path)
    try:
        return [_alert_document(conn, row) for row in conn.execute(query, params)]
    finally:
        conn.close()


def get_alert(db_path, alert_id):
    conn = _connect(db_path)
    try:
        row = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
        if row is None:
            raise ValueError(f"Unknown alert_id: {alert_id}.")
        return _alert_document(conn, row, with_activity=True)
    finally:
        conn.close()


def _require_alert(conn, alert_id):
    row = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
    if row is None:
        raise ValueError(f"Unknown alert_id: {alert_id}.")
    return row


def _valid_note(note, *, required=False):
    if note is None and not required:
        return None
    if not isinstance(note, str) or not note.strip():
        raise ValueError("A non-empty justification note is required.")
    return note.strip()


def change_status(db_path, alert_id, new_status, *, note=None):
    if new_status not in STATUSES:
        raise ValueError("Invalid alert status.")
    note = _valid_note(note, required=new_status == "closed")
    conn = _connect(db_path, write=True)
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = _require_alert(conn, alert_id)
        old_status = row["status"]
        if new_status not in TRANSITIONS[old_status]:
            raise ValueError(f"Invalid status transition: {old_status} -> {new_status}.")
        if new_status == "closed" and row["disposition"] == "undetermined":
            raise ValueError("Set a disposition before closing an alert.")
        now = _utc_now()
        conn.execute("UPDATE alerts SET status = ?, updated_at = ? WHERE alert_id = ?",
                     (new_status, now, alert_id))
        conn.execute("""INSERT INTO alert_activity
            (alert_id, action, previous_value, new_value, note, created_at)
            VALUES (?, 'status', ?, ?, ?, ?)""",
            (alert_id, old_status, new_status, note, now))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return get_alert(db_path, alert_id)


def set_disposition(db_path, alert_id, disposition, *, note=None):
    if disposition not in DISPOSITIONS:
        raise ValueError("Invalid alert disposition.")
    note = _valid_note(note)
    conn = _connect(db_path, write=True)
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = _require_alert(conn, alert_id)
        previous = row["disposition"]
        if previous == disposition:
            raise ValueError("Disposition is already set to that value.")
        if row["status"] == "closed":
            raise ValueError("Reopen a closed alert before changing its disposition.")
        now = _utc_now()
        conn.execute("UPDATE alerts SET disposition = ?, updated_at = ? WHERE alert_id = ?",
                     (disposition, now, alert_id))
        conn.execute("""INSERT INTO alert_activity
            (alert_id, action, previous_value, new_value, note, created_at)
            VALUES (?, 'disposition', ?, ?, ?, ?)""",
            (alert_id, previous, disposition, note, now))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return get_alert(db_path, alert_id)


def add_note(db_path, alert_id, note):
    note = _valid_note(note, required=True)
    conn = _connect(db_path, write=True)
    try:
        conn.execute("BEGIN IMMEDIATE")
        _require_alert(conn, alert_id)
        now = _utc_now()
        conn.execute("UPDATE alerts SET updated_at = ? WHERE alert_id = ?", (now, alert_id))
        conn.execute("""INSERT INTO alert_activity
            (alert_id, action, note, created_at) VALUES (?, 'note', ?, ?)""",
            (alert_id, note, now))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return get_alert(db_path, alert_id)


def get_timeline(db_path, alert_id, *, context_minutes=0):
    if type(context_minutes) is not int or not 0 <= context_minutes <= 1440:
        raise ValueError("context_minutes must be an integer from 0 to 1440.")
    alert = get_alert(db_path, alert_id)
    refs = {(ref["source"], ref["event_identifier"]) for ref in alert["evidence"]}
    start = datetime.fromisoformat(alert["event_time_start"])
    end = datetime.fromisoformat(alert["event_time_end"])
    lower = start - timedelta(minutes=context_minutes)
    upper = end + timedelta(minutes=context_minutes)
    timeline = []
    for event in fetch_events(db_path):
        key = (event["source"], event["event_identifier"])
        is_evidence = key in refs
        if not is_evidence and (
            context_minutes == 0 or event["host"] != alert["host"]
            or not lower <= datetime.fromisoformat(event["timestamp"]) <= upper
        ):
            continue
        timeline.append({
            "role": "evidence" if is_evidence else "context",
            **event,
        })
    if not refs <= {(row["source"], row["event_identifier"]) for row in timeline}:
        raise ValueError("Alert evidence is missing from the event store.")
    return sorted(timeline, key=lambda row: (
        datetime.fromisoformat(row["timestamp"]), row["source"],
        row["event_identifier"], row["role"],
    ))


def _safe_csv_cell(value):
    if value is None:
        return ""
    text = str(value)
    probe = text.lstrip(" \t\r\n\ufeff\u200b")
    if text and (text[0] in "\t\r\n\ufeff\u200b" or probe.startswith(("=", "+", "-", "@"))):
        return "'" + text
    return text


def export_alerts(db_path, output_path, format_name, **filters):
    """Export selected alerts without overwriting an existing path."""
    if format_name not in ("json", "csv"):
        raise ValueError("format must be json or csv.")
    alerts = [get_alert(db_path, row["alert_id"]) for row in list_alerts(db_path, **filters)]
    path = Path(output_path)
    with path.open("x", encoding="utf-8", newline="") as file:
        if format_name == "json":
            json.dump(alerts, file, ensure_ascii=False, indent=2)
            file.write("\n")
        else:
            fields = (
                "alert_id", "rule_id", "rule_name", "severity", "status",
                "disposition", "host", "account", "event_time_start",
                "event_time_end", "created_at", "updated_at",
                "rule_config_fingerprint", "alert_fingerprint",
                "evidence_json", "mitre_attack_json", "detection_context_json",
                "activity_json",
            )
            writer = csv.DictWriter(file, fieldnames=fields)
            writer.writeheader()
            for alert in alerts:
                row = {key: alert.get(key) for key in fields}
                for key, source in (
                    ("evidence_json", "evidence"),
                    ("mitre_attack_json", "mitre_attack"),
                    ("detection_context_json", "detection_context"),
                    ("activity_json", "activity"),
                ):
                    row[key] = _canonical(alert[source])
                writer.writerow({key: _safe_csv_cell(value) for key, value in row.items()})
    return len(alerts)
