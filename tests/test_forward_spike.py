"""1 to 3 clock values far past both log-order neighbours (a forward spike) are not dates. Invented values only."""
import calendar, os, sys
from datetime import datetime, timezone
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from zero_log_parser import Gen2

NOW = datetime(2026, 11, 1, tzinfo=timezone.utc)
BASE = calendar.timegm((2025, 3, 10, 9, 0, 0))
SPIKE = calendar.timegm((2029, 2, 1, 4, 0, 0))     # under the 30-month ceiling for NOW
DAY = 86400


def _e(raw, event):
    return {'original_timestamp': raw, 'event': event}


def _run(raws, now=NOW):
    out = Gen2.assign_legacy_times([(0, _e(r, str(i)), i) for i, r in enumerate(raws)], 0, now=now)
    return {p['event']: p for _, p, _ in out}


def _fmt(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def test_spike_with_close_neighbours_takes_earlier_time():
    r = _run([BASE, BASE + 10, SPIKE, BASE + 40, BASE + 50])
    assert r['2']['time_source'] == 'backfilled'
    assert r['2']['time'] == _fmt(BASE + 10)
    assert r['2']['raw_timestamp'] == SPIKE
    assert r['2']['uptime_s'] is None
    for k in ('0', '1', '3', '4'):
        assert r[k]['time_source'] == 'clock'


def test_spike_with_far_neighbours_is_invalid():
    r = _run([BASE, BASE + 10, SPIKE, BASE + 3600, BASE + 3700])
    assert r['2']['time_source'] == 'invalid'
    assert r['2']['time'] == 'Unknown'
    assert r['2']['raw_timestamp'] == SPIKE


def test_three_entry_spike_and_four_entry_run():
    r = _run([BASE, SPIKE, SPIKE + 5, SPIKE + 9, BASE + 30])
    assert [r[k]['time_source'] for k in '123'] == ['backfilled'] * 3
    # four values in a row are not a spike
    r = _run([BASE, SPIKE, SPIKE + 5, SPIKE + 9, SPIKE + 12, BASE + 30])
    assert [r[k]['time_source'] for k in '1234'] == ['clock'] * 4


def test_not_a_spike():
    # neighbours more than a day apart
    assert _run([BASE, SPIKE, BASE + 2 * DAY])['1']['time_source'] == 'clock'
    # less than a year past a neighbour
    near = BASE + 300 * DAY
    assert _run([BASE, near, BASE + 30])['1']['time_source'] == 'clock'
    # no neighbour after it
    assert _run([BASE, BASE + 10, SPIKE])['2']['time_source'] == 'clock'


def test_spike_does_not_anchor_backfill():
    # key-on cycle: uptime 0, 1, 2, then the spike, then the real clock. The real clock anchors.
    r = _run([BASE, 0, 1, 2, SPIKE, BASE + 20, BASE + 25])
    assert r['4']['time_source'] == 'backfilled'
    for k in ('1', '2', '3'):
        assert r[k]['time_source'] == 'backfilled'
    assert r['3']['time'] == _fmt(BASE + 20)


def test_uptime_between_does_not_break_neighbours():
    # uptime entries are not wall-clock values and do not count as neighbours
    r = _run([BASE, SPIKE, 5, BASE + 20])
    assert r['1']['time_source'] == 'backfilled'
    assert r['1']['time'] == _fmt(BASE)


def test_ceiling_unchanged():
    # past the 30-month ceiling stays invalid, whatever its neighbours
    late = calendar.timegm((2031, 1, 1, 0, 0, 0))
    r = _run([BASE, BASE + 10, late, BASE + 20])
    assert r['2']['time_source'] == 'invalid'


def test_forward_spikes_helper():
    v = [(0, BASE), (1, SPIKE), (2, BASE + 5), (5, BASE + 9)]
    assert Gen2.forward_spikes(v) == {1: (0, 2)}
    assert Gen2.forward_spikes([]) == {}
    assert Gen2.forward_spikes([(0, BASE)]) == {}


def test_date_seen_elsewhere_is_not_a_spike():
    # the spike's date is the date of 20 other clock values in the log: left as clock
    later = [SPIKE + 600 + 60 * k for k in range(20)]
    r = _run([BASE, BASE + 10, SPIKE, BASE + 20] + later)
    assert r['2']['time_source'] == 'clock'
    # with 19 it is a spike
    r = _run([BASE, BASE + 10, SPIKE, BASE + 20] + later[:19])
    assert r['2']['time_source'] == 'backfilled'


def test_spike_still_counts_in_the_backfill_window():
    # an uptime in a cycle that never gets a date, longer than the window without the spike
    # and shorter than it with the spike, stays uptime as before
    up = 3 * 365 * DAY
    r = _run([BASE, BASE + 10, SPIKE, BASE + 20, up])
    assert r['2']['time_source'] == 'backfilled'
    assert r['4']['time_source'] == 'uptime'


def test_entries_dropped_later_take_no_part():
    # 20 copies of the spike (dropped later as copies) neither count for the date-seen rule
    # nor act as neighbours
    raws = [BASE, SPIKE] + [SPIKE] * 20 + [BASE + 20]
    coll = [(0, _e(r, str(i)), i) for i, r in enumerate(raws)]
    out = Gen2.assign_legacy_times(coll, 0, now=NOW, spike_skip=set(range(2, 22)))
    r = {p['event']: p for _, p, _ in out}
    assert r['1']['time_source'] == 'backfilled'
    # without spike_skip the copies count: 20 values on that date, no spike
    assert _run(raws)['1']['time_source'] == 'clock'
