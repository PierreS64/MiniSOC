from collections import defaultdict
from datetime import datetime, timedelta

from minisoc.rules import DetectionRule, load_rule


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
    for key, group in groups.items():
        group.sort(key=lambda item: item[0])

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
                })

                # Limit to one alert per configured group per run
                break

    return alerts
