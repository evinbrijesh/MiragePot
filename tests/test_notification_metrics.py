"""Tests for notification metrics recording via the metrics collector."""

from miragepot.metrics import get_metrics_collector


def test_notification_metrics_recorded():
    """Notification sent/failed/queue metrics should appear in Prometheus output."""
    metrics = get_metrics_collector()

    metrics.record_notification_sent("discord", "session_end", 0.234)
    metrics.record_notification_failed("discord", "high_threat_command", "timeout")
    metrics.update_notification_queue_size(5)

    output = metrics.get_metrics().decode("utf-8")

    expected = [
        "miragepot_notifications_sent_total",
        "miragepot_notifications_failed_total",
        "miragepot_notification_delivery_duration_seconds",
        "miragepot_notification_queue_size",
    ]
    for name in expected:
        assert name in output, f"missing metric: {name}"
