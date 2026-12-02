from collections import defaultdict
from datetime import datetime, timedelta


def detect_multiple_failed_logins(events):
    """Detect repeated failed logins using rule DET-001."""
    groups = defaultdict(list)
    alerts = []

    threshold = 3
    window_size = timedelta(minutes=5)

    # Filter and group failed login events
    for event in events:
        if event["event_id"] != 4625:
            continue

        key = (event["host"], event["user"])
        timestamp = datetime.fromisoformat(event["timestamp"])

        groups[key].append((timestamp, event))

    # Process each host/user group independently
    for (host, user), group in groups.items():
        group.sort(key=lambda item: item[0])

        left = 0

        for right in range(len(group)):
            # Remove events outside the five-minute window
            while group[right][0] - group[left][0] > window_size:
                left += 1

            event_count = right - left + 1

            if event_count >= threshold:
                evidence = group[left:right + 1]

                alerts.append({
                    "rule_id": "DET-001",
                    "host": host,
                    "user": user,
                    "start_time": evidence[0][1]["timestamp"],
                    "end_time": evidence[-1][1]["timestamp"],
                    "event_identifiers": [
                        event["event_identifier"]
                        for _, event in evidence
                    ],
                })

                # Limit to one alert per host/user per run
                break

    return alerts