"""Тесты для EventMonitor."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from event_monitor.monitor import EventMonitor


def test_counter_is_updated() -> None:
    monitor = EventMonitor(window_seconds=5, threshold=10)

    monitor.process_event("192.168.1.1", "scan", "2026-01-01T12:00:00")
    monitor.process_event("192.168.1.1", "login", "2026-01-01T12:00:01")

    assert monitor.event_counter["scan"] == 1
    assert monitor.event_counter["login"] == 1


def test_alert_is_created() -> None:
    monitor = EventMonitor(window_seconds=5, threshold=2)

    base_time = datetime(2026, 1, 1, 12, 0, 0)

    monitor.process_event("10.0.0.5", "scan", base_time)
    monitor.process_event("10.0.0.5", "scan", base_time + timedelta(seconds=1))
    alert = monitor.process_event("10.0.0.5", "ddos", base_time + timedelta(seconds=2))

    assert alert is not None
    assert alert["ip"] == "10.0.0.5"
    assert alert["events_in_window"] == 3


def test_average_frequency() -> None:
    monitor = EventMonitor(window_seconds=5, threshold=10)

    monitor.process_event("10.0.0.1", "scan", "2026-01-01T12:00:00")
    monitor.process_event("10.0.0.2", "login", "2026-01-01T12:00:10")

    result = monitor.average_frequency()

    assert result["events"] == 2
    assert result["duration_seconds"] == 10
    assert result["events_per_second"] == 0.2


def test_distribution_by_ip() -> None:
    monitor = EventMonitor(window_seconds=5, threshold=10)

    monitor.process_event("192.168.1.1", "scan", "2026-01-01T12:00:00")
    monitor.process_event("192.168.1.1", "login", "2026-01-01T12:00:01")

    result = monitor.event_type_distribution_by_ip()

    assert result["192.168.1.1"] == {
        "scan": 1,
        "login": 1,
    }


def test_quiet_and_noisy_ips() -> None:
    monitor = EventMonitor(window_seconds=5, threshold=10)

    monitor.process_event("10.0.0.1", "scan", "2026-01-01T12:00:00")

    monitor.process_event("10.0.0.2", "scan", "2026-01-01T12:00:01")
    monitor.process_event("10.0.0.2", "scan", "2026-01-01T12:00:02")

    result = monitor.quiet_and_noisy_ips(top_n=1)

    assert result["quiet_ips"] == [
        {
            "ip": "10.0.0.1",
            "events": 1,
        }
    ]

    assert result["noisy_ips"] == [
        {
            "ip": "10.0.0.2",
            "events": 2,
        }
    ]


def test_invalid_threshold() -> None:
    with pytest.raises(ValueError):
        EventMonitor(window_seconds=5, threshold=0)