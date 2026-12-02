from collections import defaultdict
from datetime import datetime, timedelta

from minisoc.rules import DetectionRule, SequenceRule, SingleEventRule, load_rule


def detect_multiple_failed_logins(events, rule: DetectionRule | None = None):
    """Detect threshold crossings using a validated DET-001 rule."""
    if rule is None:
        rule = load_rule()
    if not isinstance(rule, DetectionRule):
        raise TypeError("rule must be a validated DetectionRule.")
    if not rule.enabled:
        return []

    groups = defaultdict(list)
    alerts = []

    window_size = timedelta(minutes=rule.window_minutes)

    # Filter and group failed login events
    for event in events:
        if event["event_id"] != rule.event_id:
            continue

        key = tuple(event.get(field) for field in rule.group_by)
        if any(value is None or value == "" for value in key):
            continue
        timestamp = datetime.fromisoformat(event["timestamp"])

        groups[key].append((timestamp, event))

    # Process each configured group independently
    for key, group in sorted(groups.items()):
        group.sort(key=lambda item: (
            item[0], item[1]["source"], item[1]["event_identifier"]
        ))

        left = 0

        for right in range(len(group)):
            # Remove events outside the configured window
            while group[right][0] - group[left][0] > window_size:
                left += 1

            event_count = right - left + 1

            if event_count >= rule.threshold:
                evidence = group[left:right + 1]
                group_values = dict(zip(rule.group_by, key))

                alerts.append({
                    "rule_id": rule.rule_id,
                    "rule_name": "Multiple Failed Logins",
                    "severity": rule.severity,
                    "group_by": group_values,
                    "host": group_values.get("host"),
                    "user": group_values.get("user"),
                    "start_time": evidence[0][1]["timestamp"],
                    "end_time": evidence[-1][1]["timestamp"],
                    "event_identifiers": [
                        event["event_identifier"]
                        for _, event in evidence
                    ],
                    "evidence": [_evidence(event) for _, event in evidence],
                    "mitre_attack": list(rule.mitre_attack),
                    "attack_metadata": [dict(item) for item in rule.attack_metadata],
                })

                # Limit to one alert per configured group per run
                break

    return alerts


def _evidence(event):
    """Identify one stored event without assuming record IDs are global."""
    return {
        "source": event["source"],
        "event_identifier": event["event_identifier"],
        "timestamp": event["timestamp"],
    }


def detect_success_after_failures(events, rule: SequenceRule):
    """Find the first qualifying success per strict identity and run."""
    if not isinstance(rule, SequenceRule):
        raise TypeError("rule must be a validated SequenceRule.")
    if not rule.enabled:
        return []

    groups = defaultdict(list)
    for event in events:
        if event["event_id"] not in (
            rule.failure_event_id, rule.success_event_id
        ):
            continue
        key = tuple(event.get(field) for field in rule.correlate_by)
        # Required identity fields cannot be absent. Optional fields compare
        # exactly, including None; None is never a wildcard.
        if any(event.get(field) in (None, "") for field in (
            "source", "host", "user"
        )):
            continue
        groups[key].append((datetime.fromisoformat(event["timestamp"]), event))

    window = timedelta(seconds=rule.window_seconds)
    alerts = []
    for key, group in sorted(groups.items(), key=lambda item: repr(item[0])):
        group.sort(key=lambda item: (
            item[0], item[1]["source"], item[1]["event_identifier"],
            item[1]["event_id"],
        ))
        failures = []
        for success_time, event in group:
            if event["event_id"] == rule.failure_event_id:
                failures.append((success_time, event))
                continue
            failures = [
                item for item in failures
                if item[0] >= success_time - window
            ]
            evidence = [
                item for item in failures if item[0] < success_time
            ]
            if len(evidence) < rule.failure_threshold:
                continue
            context = dict(zip(rule.correlate_by, key))
            alerts.append({
                "rule_id": rule.rule_id,
                "rule_name": rule.name,
                "severity": rule.severity,
                "host": context["host"],
                "user": context["user"],
                "domain": context["domain"],
                "source_ip": context["source_ip"],
                "failure_count": len(evidence),
                "start_time": evidence[0][1]["timestamp"],
                "end_time": event["timestamp"],
                "success_time": event["timestamp"],
                "failed_events": [_evidence(item[1]) for item in evidence],
                "success_event": _evidence(event),
                "correlation": context,
                "mitre_attack": list(rule.mitre_attack),
                "attack_metadata": [dict(item) for item in rule.attack_metadata],
            })
            break
    return sorted(alerts, key=lambda alert: (
        alert["success_time"], alert["success_event"]["source"],
        alert["success_event"]["event_identifier"],
    ))


def detect_single_events(events, rule: SingleEventRule):
    """Emit one source-scoped alert for each matching management event."""
    if not isinstance(rule, SingleEventRule):
        raise TypeError("rule must be a validated SingleEventRule.")
    if not rule.enabled:
        return []
    selected = sorted(
        (event for event in events if event["event_id"] == rule.event_id),
        key=lambda event: (
            datetime.fromisoformat(event["timestamp"]),
            event["source"], event["event_identifier"],
        ),
    )
    alerts = []
    seen = set()
    sensitive_groups = dict(rule.sensitive_groups)
    for event in selected:
        if rule.rule_id == "DET-005" and (
            event.get("provider") != rule.required_provider
            or event.get("channel") != rule.required_channel
        ):
            continue
        identity = (event["source"], event["event_identifier"])
        if identity in seen:
            continue
        seen.add(identity)
        alert = {
            "rule_id": rule.rule_id,
            "rule_name": rule.name,
            "severity": rule.severity,
            "timestamp": event["timestamp"],
            "host": event["host"],
            "source": event["source"],
            "actor": {
                "user": event.get("actor_user"),
                "domain": event.get("actor_domain"),
                "sid": event.get("actor_sid"),
                "logon_id": event.get("actor_logon_id"),
            },
            "evidence": _evidence(event),
            "mitre_attack": list(rule.mitre_attack),
            "attack_metadata": [dict(item) for item in rule.attack_metadata],
        }
        if rule.rule_id == "DET-003":
            alert["new_account"] = {
                "user": event["user"],
                "domain": event.get("domain"),
                "sid": event.get("target_sid"),
            }
        elif rule.rule_id == "DET-004":
            group_sid = event.get("target_sid")
            group_label = sensitive_groups.get(group_sid)
            if group_label is not None:
                alert["severity"] = rule.sensitive_severity
            alert["target_group"] = {
                "name": event["user"],
                "domain": event.get("domain"),
                "sid": group_sid,
            }
            alert["member"] = {
                "name": event.get("member_name"),
                "sid": event.get("member_sid"),
            }
            alert["sensitive_group"] = group_label is not None
            alert["configured_group_label"] = group_label
        else:
            alert["provider"] = event.get("provider")
            alert["channel"] = event.get("channel")
        alerts.append(alert)
    return alerts


def detect_events(events, rules):
    """Run validated rules over one stored-event snapshot in rule order."""
    alerts = []
    seen = set()
    for rule in rules:
        if not isinstance(rule, (DetectionRule, SequenceRule, SingleEventRule)):
            raise TypeError("rules must contain validated detection rules.")
        if rule.rule_id in seen:
            raise ValueError(f"Duplicate rule ID: {rule.rule_id}.")
        seen.add(rule.rule_id)
        if isinstance(rule, DetectionRule):
            alerts.extend(detect_multiple_failed_logins(events, rule))
        elif isinstance(rule, SequenceRule):
            alerts.extend(detect_success_after_failures(events, rule))
        else:
            alerts.extend(detect_single_events(events, rule))
    return alerts
