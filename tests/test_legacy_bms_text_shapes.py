"""Legacy BMS text lines written with the time bytes out of step: shape A
(00 inside the time, top time byte at block byte 5, text from byte 6 with no
colon after the level word) and shape B (three time bytes, the text from byte
4, a length byte one more than the entry holds). Synthetic files, invented
times."""
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import LogData, LogFile

T0 = 1_700_000_000


def _entry(message_type, timestamp, payload):
    body = bytes([message_type]) + struct.pack('<I', timestamp) + bytes(payload)
    return bytearray([0xb2, len(body) + 2]) + body


def _text(timestamp, text):
    return _entry(0xfd, timestamp, text + b'\x00')


def _shape_a(timestamp, level, text):
    t = struct.pack('<I', timestamp)
    body = b'\xfd' + t[:3] + b'\x00' + t[3:] + level + b' ' + text + b'\x00'
    return bytearray([0xb2, len(body) + 2]) + body


def _shape_b(timestamp, text):
    """Three time bytes and a length byte that also counts the next 0xb2."""
    body = b'\xfd' + struct.pack('<I', timestamp)[:3] + text + b'\x00'
    return bytearray([0xb2, len(body) + 3]) + body


def _decode(entries_bytes, magic=b'BMS\x00'):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, 'test.bin')
        header = bytearray(0x600)
        header[0:4] = magic
        header[0x26:0x2a] = b'\xa1\xa1\xa1\xa1'
        header[0x2a:0x2a + 20] = b'Jan  1 2020 00:00:00'
        start = 0x610
        header += b'\xa2\xa2\xa2\xa2' + struct.pack('<III', start + len(entries_bytes), start, len(entries_bytes))
        header += b'\x00' * (start - len(header))
        with open(path, 'wb') as f:
            f.write(bytes(header) + bytes(entries_bytes))
        return LogData(LogFile(path), timezone_offset=0)._processed_entries


def _by_number(entries):
    return {e.entry_number: e for e in entries}


def test_shape_a_reads_time_from_bytes_1_3_and_5_and_message_from_byte_6():
    buf = _text(T0, b'DEBUG: CAN Link Is Up') + _shape_a(T0 + 60, b'DEBUG', b'Entered Idle State') \
        + _text(T0 + 120, b'DEBUG: CAN Link Is Down')
    e = _by_number(_decode(buf))
    assert e[2].event == 'Entered Idle State'
    assert e[2].log_level == 'DEBUG'
    assert e[2].time_source == 'clock'
    assert int(e[2].original_timestamp) == T0 + 60
    assert [e[1].event, e[3].event] == ['CAN Link Is Up', 'CAN Link Is Down']


def test_shape_a_left_alone_outside_bms_logs():
    buf = _text(T0, b'DEBUG: x') + _shape_a(T0 + 60, b'DEBUG', b'Entered Idle State')
    e = _by_number(_decode(buf, magic=b'MBB\x00'))
    assert e[2].event != 'Entered Idle State'


def test_shape_b_entry_and_the_entry_it_hid_are_both_decoded_and_numbers_kept():
    buf = _text(T0, b'DEBUG: first') + _shape_b(T0 + 60, b'DEBUG: CAN Link Is Up') \
        + _text(T0 + 61, b'DEBUG: CAN Link Is Down') + _text(T0 + 120, b'DEBUG: last')
    e = _by_number(_decode(buf))
    # the walk's numbers are kept (entry 4 is its read past the last 0xb2,
    # as without the change); the recovered entry takes the next number
    assert sorted(e) == [1, 2, 3, 4, 5]
    assert e[1].event == 'first' and e[3].event == 'last'
    # the short entry: its text from byte 4, and no time (three of its four bytes)
    assert e[2].event == 'CAN Link Is Up' and e[2].log_level == 'DEBUG'
    assert e[2].time_source is None and e[2].timestamp == 'Unknown'
    # the entry the walk used to step over takes the number after the last
    assert e[5].event == 'CAN Link Is Down'
    assert int(e[5].original_timestamp) == T0 + 61 and e[5].time_source == 'clock'
    # and names the entry it follows in the file; the others name none
    assert e[5].follows_entry_number == 2
    assert [e[n].follows_entry_number for n in (1, 2, 3, 4)] == [None] * 4


def test_shape_b_needs_a_whole_entry_at_the_last_counted_byte():
    # the next entry's own length does not end on a 0xb2: nothing recovered
    hidden = _text(T0 + 61, b'DEBUG: CAN Link Is Down')
    hidden[1] += 3
    buf = _text(T0, b'DEBUG: first') + _shape_b(T0 + 60, b'DEBUG: CAN Link Is Up') + hidden \
        + _text(T0 + 120, b'DEBUG: last') + _text(T0 + 180, b'DEBUG: after')
    e = _by_number(_decode(buf))
    assert 'CAN Link Is Down' not in [x.event for x in e.values()]
    assert e[2].event == 'EBUG: CAN Link Is Up'


def test_a_whole_text_line_is_unchanged():
    buf = _text(T0, b'DEBUG: first') + _text(T0 + 60, b'ERROR: PL536 Wait For Conversion Failed')
    e = _by_number(_decode(buf))
    assert [e[1].event, e[2].event] == ['first', 'PL536 Wait For Conversion Failed']
    assert int(e[2].original_timestamp) == T0 + 60


def _times(collected):
    from zero_log_parser import Gen2
    from datetime import datetime, timezone
    out = Gen2.assign_legacy_times(collected, now=datetime.fromtimestamp(T0 + 86400, timezone.utc))
    return [(p.get('time_source'), p.get('time')) for _ts, p, _n in out]


def test_an_entry_read_again_does_not_move_the_others():
    # an uptime entry, then an entry read again with a clock time it did not
    # have before (it took no part), then a clock entry: the uptime entry is
    # backfilled from the later clock entry, as before
    before = _times([(0, {'original_timestamp': 100}, 0), (0, {'original_timestamp': T0 + 120}, 2)])
    after = _times([(0, {'original_timestamp': 100}, 0),
                    (0, {'original_timestamp': T0 + 61, '_placement_raw': None}, 1),
                    (0, {'original_timestamp': T0 + 120}, 2)])
    assert after[0] == before[0] and after[2] == before[1]
    assert after[0][0] == 'backfilled'
    # the entry read again shows its own clock time
    assert after[1][0] == 'clock'
    # without the rule it would have been the anchor
    plain = _times([(0, {'original_timestamp': 100}, 0), (0, {'original_timestamp': T0 + 61}, 1),
                    (0, {'original_timestamp': T0 + 120}, 2)])
    assert plain[0] != before[0]


def test_an_entry_read_again_is_placed_with_its_old_value():
    # the old value was an uptime that started a power cycle; it still does,
    # and the entry shows its own (clock) time
    old = 50
    before = _times([(0, {'original_timestamp': T0}, 0), (0, {'original_timestamp': old}, 1),
                     (0, {'original_timestamp': 20}, 2), (0, {'original_timestamp': T0 + 300}, 3)])
    after = _times([(0, {'original_timestamp': T0}, 0),
                    (0, {'original_timestamp': T0 + 60, '_placement_raw': old}, 1),
                    (0, {'original_timestamp': 20}, 2), (0, {'original_timestamp': T0 + 300}, 3)])
    assert [after[0], after[2], after[3]] == [before[0], before[2], before[3]]
    assert after[1][0] == 'clock'


def test_an_entry_read_again_with_an_uptime_is_not_backfilled():
    after = _times([(0, {'original_timestamp': 30, '_placement_raw': None}, 0),
                    (0, {'original_timestamp': 40}, 1), (0, {'original_timestamp': T0 + 120}, 2)])
    assert after[0] == ('uptime', '+0:00:30')
    assert after[1][0] == 'backfilled'


def test_shape_a_with_the_same_time_either_way_is_placed_as_any_other():
    # byte 5 is 00: the time read from bytes 1-3 and 5 is the one the walk
    # read, so the uptime entry is backfilled from the later clock entry
    buf = _shape_a(30, b'DEBUG', b'Log data at offset 0x0:') + _text(40, b'DEBUG: x') \
        + _text(T0 + 120, b'DEBUG: last')
    e = _by_number(_decode(buf))
    assert e[1].event == 'Log data at offset 0x0:'
    assert e[1].log_level == 'DEBUG'
    assert e[1].time_source == e[2].time_source == 'backfilled'
