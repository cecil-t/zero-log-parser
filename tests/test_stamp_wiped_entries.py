"""
Tests for entries whose 0xb2, or 0xb2 and length byte, the download stamp
wiped (Gen2.stamp_wiped_length, collect_paged_bms_entries,
drop_duplicate_entries). When the main board relays a paged BMS log it
writes 00 f0 ff 00 at each 128-byte page start; where that lands on an
entry's first bytes, the walk finds no 0xb2 and the entry used to be an
unvisited gap. It is decoded when its type byte survives, its length is
known and it ends exactly at the next 0xb2. Synthetic buffers only.
"""

import logging
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2

MARK = b'\x00\xf0\xff\x00'
T0 = 1650000000
LOG = logging.getLogger('test_stamp_wiped_entries')


def _entry(message_type, payload, ts=T0):
    body = bytes([message_type]) + struct.pack('<I', ts) + bytes(payload)
    return bytearray([0xb2, len(body) + 2]) + bytearray(body)


def _fill(n, start=1):
    """n bytes, 1..100, never 0xb2 or 0xfe."""
    return bytes(((start + i) % 100) + 1 for i in range(n))


def _buffer(wiped, lost):
    """Three pages. Entries fill page 0 so the one before the lost entry ends
    `4 - wiped` bytes into the stamp at 128; the stamp then wipes the lost
    entry's first `wiped` bytes (1: the 0xb2, 2: the 0xb2 and length byte).
    A plain entry follows it, and page 2 carries its stamp inside filler."""
    buf = bytearray()
    buf += _entry(0x62, _fill(57))                     # 0..64
    end_before = 128 + 4 - wiped
    buf += _entry(0x62, _fill(end_before - 64 - 7))    # 64..end_before
    buf += lost
    buf += _entry(0x63, _fill(20, 7))
    buf += _entry(0x64, _fill(384 - len(buf) - 7 - 1, 3))
    buf += b'\x00'
    buf[128:132] = MARK
    buf[256:260] = MARK
    assert len(buf) == 384 and buf[128 + 4 - wiped] in (MARK[-wiped],)
    return bytes(buf)


def test_wiped_0xb2_is_recovered_from_its_length_byte():
    lost = _entry(0x62, _fill(30, 11), ts=T0 + 5)
    buf = _buffer(1, lost)
    spans = []
    collected = Gen2.collect_paged_bms_entries(buf, LOG, entry_spans=spans)
    recovered = [(c, s) for c, s in zip(collected, spans) if c[1].get('frame_repair')]
    assert len(recovered) == 1
    (_ts, entry, num), span = recovered[0]
    assert entry['frame_repair'] == 'download_stamp'
    assert entry['message_type'] == '0x62'
    assert entry['original_timestamp'] == T0 + 5
    assert num is None
    assert span == (131, len(lost))
    # the walk's own entries keep their numbers and order
    assert [c[2] for c in collected if not c[1].get('frame_repair')] == [0, 1, 2, 3]
    assert [c[1]['message_type'] for c in collected] == ['0x62', '0x62', '0x62', '0x63', '0x64']


def test_wiped_0xb2_and_length_recovered_for_a_fixed_length_type():
    # 0x4B cell telemetry has payload lengths 43 and 45; 43 ends at the next 0xb2
    lost = _entry(0x4b, _fill(43, 21), ts=T0 + 9)
    buf = _buffer(2, lost)
    assert Gen2.stamp_wiped_length(buf, 130, 130 + len(lost)) == len(lost)
    collected = Gen2.collect_paged_bms_entries(buf, LOG, log_type='BMS')
    recovered = [c for c in collected if c[1].get('frame_repair')]
    assert len(recovered) == 1
    assert recovered[0][1]['message_type'] == '0x4B'
    assert recovered[0][1]['original_timestamp'] == T0 + 9


def test_escape_pairs_count_once_toward_a_fixed_length():
    payload = bytearray(_fill(43, 21))
    payload[10] = 0xb2                                  # escaped as fe 4d: one more byte on disk
    body = bytes([0x4b]) + struct.pack('<I', T0) + bytes(payload)
    escaped = body.replace(b'\xb2', b'\xfe\x4d')
    lost = bytearray([0xb2, len(escaped) + 2]) + escaped
    buf = _buffer(2, lost)
    assert Gen2.stamp_wiped_length(buf, 130, 130 + len(lost)) == len(lost)


def test_wiped_length_not_recovered_without_a_fixed_length():
    # text (0xfd) has no fixed length, so a wiped length byte cannot be known
    lost = _entry(0xfd, b'\x00' * 6 + b'Some text here')
    buf = _buffer(2, lost)
    assert Gen2.stamp_wiped_length(buf, 130, 130 + len(lost)) is None
    collected = Gen2.collect_paged_bms_entries(buf, LOG, log_type='BMS')
    assert not [c for c in collected if c[1].get('frame_repair')]


def test_length_byte_that_does_not_reach_the_next_0xb2_is_not_used():
    lost = _entry(0x62, _fill(30, 11))
    lost[1] += 1                                        # one past the next 0xb2
    buf = _buffer(1, lost)
    assert Gen2.stamp_wiped_length(buf, 131, 131 + len(lost)) is None


def test_no_stamp_at_a_page_start_no_recovery():
    lost = _entry(0x62, _fill(30, 11))
    buf = bytearray(_buffer(1, lost))
    buf[128:132] = b'\x01\x02\x03\x04'                   # not the stamp
    assert Gen2.stamp_wiped_length(bytes(buf), 131, 131 + len(lost)) is None


def _dedupe_buffer(first_payload, recovered_payload, third_payload):
    a = _entry(0xfd, first_payload)
    r = _entry(0xfd, recovered_payload)
    c = _entry(0xfd, third_payload)
    buf = bytes(a + _fill(80) + r + _fill(80, 9) + c)
    spans = [(0, len(a)), (len(a) + 80, len(r)), (len(a) + 80 + len(r) + 80, len(c))]
    collected = [(0, {'event': 'a'}, 0), (0, {'event': 'r', 'frame_repair': 'download_stamp'}, 2),
                 (0, {'event': 'c'}, 1)]
    return buf, collected, spans


def test_existing_entry_not_dropped_as_a_copy_of_a_recovered_one():
    buf, collected, spans = _dedupe_buffer(b'\x01' * 12, b'\x02' * 12, b'\x02' * 12)
    out = Gen2.drop_duplicate_entries(buf, collected, spans)
    assert [(p['event'], n) for _, p, n in out] == [('a', 0), ('r', 2), ('c', 1)]


def test_recovered_copy_of_an_earlier_entry_is_dropped_others_keep_numbers():
    buf, collected, spans = _dedupe_buffer(b'\x01' * 12, b'\x01' * 12, b'\x03' * 12)
    out = Gen2.drop_duplicate_entries(buf, collected, spans)
    assert [(p['event'], n) for _, p, n in out] == [('a', 0), ('c', 1)]


def test_recovered_entry_takes_no_part_in_wrong_clock_runs():
    far = 4102444800  # 2100-01-01
    collected = []
    for k in range(Gen2.WRONG_CLOCK_RUN_MIN):
        collected.append((0, {'raw_timestamp': far + k, 'time_source': 'invalid'}, k))
        if k == 3:
            collected.append((0, {'raw_timestamp': 1650000000, 'time_source': 'clock',
                                  'frame_repair': 'download_stamp'}, None))
    Gen2.label_time_notes(collected)
    notes = [p.get('time_note') for _, p, _ in collected if not p.get('frame_repair')]
    assert notes == ['wrong_clock_run'] * Gen2.WRONG_CLOCK_RUN_MIN


def test_recovered_entry_is_marked_numbered_after_the_walk():
    lost = _entry(0x62, _fill(30, 11), ts=T0 + 5)
    collected = Gen2.collect_paged_bms_entries(_buffer(1, lost), LOG, entry_spans=[])
    marked = [c[1].get('_numbered_after_walk', False) for c in collected]
    assert marked == [False, False, True, False, False]


def test_recovered_entries_name_the_entry_they_follow():
    collected = [(0, {'event': 'a'}, 0), (0, {'event': 'r1', '_numbered_after_walk': True}, 3),
                 (0, {'event': 'r2', '_numbered_after_walk': True}, 4), (0, {'event': 'b'}, 1),
                 (0, {'event': 'c'}, 2), (0, {'event': 'r3', '_numbered_after_walk': True}, 5)]
    Gen2.name_followed_entries(collected)
    assert [p.get('follows_entry_number') for _, p, _ in collected] == [None, 1, 1, None, None, 3]
    # one before every numbered entry follows none
    first = [(0, {'event': 'r', '_numbered_after_walk': True}, 1), (0, {'event': 'a'}, 0)]
    Gen2.name_followed_entries(first)
    assert first[0][1]['follows_entry_number'] == 0
