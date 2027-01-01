from datetime import datetime, timedelta, timezone

from api.app.services.fleet import Window, active_window, aware

UTC = timezone.utc
# 2026-03-02 is a Monday.
MONDAY = datetime(2026, 3, 2, tzinfo=UTC)
MON, TUE, SUN = 0, 1, 6


def at(days=0, hours=0, minutes=0, seconds=0):
    return MONDAY + timedelta(days=days, hours=hours, minutes=minutes, seconds=seconds)


def window(now, days=(MON,), start=120, duration=60, **override):
    return active_window(
        window_days=list(days), start_minute=start, duration_minutes=duration, now=now, **override
    )


def test_boundaries_are_start_inclusive_and_end_exclusive():
    assert window(at(hours=1, minutes=59, seconds=59)) is None
    assert window(at(hours=2)) == Window(at(hours=2), at(hours=3))
    assert window(at(hours=2, minutes=59, seconds=59)) == Window(at(hours=2), at(hours=3))
    assert window(at(hours=3)) is None


def test_weekday_must_match():
    assert window(at(days=1, hours=2)) is None
    assert window(at(days=1, hours=2), days=(TUE,)) is not None
    assert window(at(hours=2), days=()) is None


def test_cross_midnight_uses_weekday_of_start_day():
    options = {"start": 23 * 60, "duration": 120}
    expected = Window(at(hours=23), at(days=1, hours=1))
    assert window(at(hours=23), **options) == expected
    assert window(at(days=1, minutes=30), **options) == expected
    assert window(at(days=1, hours=1), **options) is None
    # Early Monday belongs to Sunday's window, which is not selected.
    assert window(at(minutes=30), **options) is None
    assert window(at(minutes=30), days=(SUN,), **options) == Window(
        at(days=-1, hours=23), at(hours=1)
    )


def test_full_day_window_started_late():
    options = {"start": 1439, "duration": 1440}
    assert window(at(days=1, hours=23, minutes=58), **options) is not None
    assert window(at(days=1, hours=23, minutes=59), **options) is None


def test_override_window():
    override = {"override_started_at": at(days=1, hours=10), "override_until": at(days=1, hours=11)}
    assert window(at(days=1, hours=9, minutes=59), **override) is None
    assert window(at(days=1, hours=10), **override) == Window(
        at(days=1, hours=10), at(days=1, hours=11)
    )
    assert window(at(days=1, hours=11), **override) is None


def test_override_takes_precedence_then_falls_back_to_schedule():
    override = {
        "override_started_at": at(hours=2, minutes=10),
        "override_until": at(hours=2, minutes=40),
    }
    assert window(at(hours=2, minutes=20), **override).start == at(hours=2, minutes=10)
    assert window(at(hours=2, minutes=50), **override).start == at(hours=2)


def test_naive_values_are_utc_and_other_zones_are_converted():
    assert aware(datetime(2026, 3, 2, 2)) == at(hours=2)
    tokyo = timezone(timedelta(hours=9))
    assert window(datetime(2026, 3, 2, 11, tzinfo=tokyo)) == Window(at(hours=2), at(hours=3))
    naive_override = {
        "override_started_at": datetime(2026, 3, 3, 10),
        "override_until": datetime(2026, 3, 3, 11),
    }
    assert window(at(days=1, hours=10, minutes=5), **naive_override) is not None
