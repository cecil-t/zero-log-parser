"""merge_log_data / LogMerge: several downloads of one board merged into one
log. Entries matched across files appear once, the least damaged copy kept;
every other entry is kept; each file's order is kept; files from different
boards are refused. Invented VINs and serials only."""
import json, os, struct, sys, types
from collections import OrderedDict
import pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from zero_log_parser import (LogData, LogFile, LogMerge, ProcessedLogEntry, MergeRefusedError,
                             MismatchingVinError, merge_log_data, generate_merged_output_name, Gen2, REV0,
                             pack_slot_from_name)

VIN_A = '538TESTA4NAB00001'     # invented, check digit valid
VIN_B = '538TESTB5NAB00002'     # invented, check digit valid
T0 = 1700000000


def entry(k, kind, raw_ts, payload, anchor, mtype=0x28, event=None, structured=None):
    raw = b'\xb2' + bytes([7 + len(payload)]) + bytes([mtype]) + struct.pack('<I', raw_ts) + payload
    dated = kind in ('clock', 'backfilled')
    return ProcessedLogEntry(
        entry_number=k + 1, timestamp=str(raw_ts), sort_timestamp=float(raw_ts) if dated else None,
        log_level='INFO', event=event or 'Event %s' % payload.hex(), conditions='',
        structured_data=structured, has_structured_data=structured is not None,
        message_type='0x%02X' % mtype, original_timestamp=str(raw_ts), raw_timestamp=raw_ts,
        time_source=kind, raw_bytes=raw, log_index=k,
        order_key=(float(raw_ts) if dated else anchor, dated, k))


def log_of(spec, name='a.bin', vin=VIN_A, vin_source='header', board=LogFile.log_type_mbb,
           platform='legacy', bms=None, pack=None, content=b''):
    """spec: [(kind, raw time, payload bytes)] in log order."""
    ents, anchor = [], float('-inf')
    for k, (kind, ts, payload) in enumerate(spec):
        e = entry(k, kind, ts, payload, anchor)
        if kind in ('clock', 'backfilled'):
            anchor = float(ts)
        ents.append(e)
    ld = object.__new__(LogData)
    # a file whose own header gives its board type
    ld.log_file = types.SimpleNamespace(log_type=board, file_path=name, raw=lambda: content or name.encode(),
                                        has_classic_vin=False,
                                        get_header_log_type=lambda: board if board in ('MBB', 'BMS') else None,
                                        get_filename_log_type=lambda: None)
    ld.header_info = OrderedDict([('VIN', vin or 'Unknown'), ('Serial number', 'Unknown'),
                                  ('BMS serial number', bms or 'Unknown'), ('Pack serial number', pack or 'Unknown')])
    ld.vin_source = vin_source if vin else None
    ld.header_json_fields = OrderedDict([('platform', platform)])
    ld.timezone_offset = 0
    ld.log_version = REV0
    ld._processed_entries = sorted(ents, key=lambda e: (-e.order_key[0], 1, e.order_key[2]) if e.order_key[1]
                                   else (-e.order_key[0], 0, -e.order_key[2]))
    ld._processing_complete = True
    ld.entries_count = len(ents)
    return ld


def boot(t):
    """A power cycle: two uptime entries with raw time 0, then the clock."""
    return [('uptime', 0, b'\x01'), ('uptime', 0, b'\x02'), ('clock', t, b'\x03'), ('clock', t + 5, b'\x04')]


def shape(log):
    return [(e.message_type, e.raw_timestamp, e.raw_bytes, e.time_source) for e in log._get_processed_entries()]


def test_boot_entries_with_raw_time_zero_are_not_collapsed():
    a = log_of(boot(T0) + boot(T0 + 100) + boot(T0 + 200))
    assert merge_log_data([a, a]).entries_count == 12


def test_self_merge_equals_the_file():
    a = log_of(boot(T0) + boot(T0 + 100))
    m = merge_log_data([a, a])
    assert shape(m) == shape(a)
    assert [e.source_entry_number for e in m._get_processed_entries()] == [e.entry_number for e in a._get_processed_entries()]
    assert all(e.matched_in == [[1, e.entry_number]] for e in m._get_processed_entries())


def test_overlap_kept_once_and_order_does_not_matter():
    a = log_of(boot(T0) + boot(T0 + 100) + boot(T0 + 200), name='a.bin')
    b = log_of(boot(T0 + 100) + boot(T0 + 200) + boot(T0 + 300), name='b.bin', content=b'other')
    ab, ba = merge_log_data([a, b]), merge_log_data([b, a])
    assert ab.entries_count == 16
    assert shape(ab) == shape(ba)
    flip = lambda e: (e.entry_number, 1 - e.source_file, e.source_entry_number,
                      sorted([1 - f, n] for f, n in e.matched_in) if e.matched_in else None)
    assert [flip(e) for e in ab._get_processed_entries()] == \
        [(e.entry_number, e.source_file, e.source_entry_number, e.matched_in) for e in ba._get_processed_entries()]
    assert [x['name'] for x in ab.source_files] == ['a.bin', 'b.bin']


def test_files_without_overlap_keep_every_entry():
    a = log_of(boot(T0))
    b = log_of(boot(T0 + 999), name='b.bin', content=b'other')
    assert merge_log_data([a, b]).entries_count == 8


def test_marker_damaged_copy_matches_and_the_intact_copy_is_kept():
    intact = entry(0, 'clock', T0, b'\x10\x20\x30\x40\x50\x60', float('-inf'), structured={'value': 1})
    raw = bytearray(intact.raw_bytes)
    raw[8:12] = Gen2.PAGE_MARKER
    damaged = entry(0, 'clock', T0, b'\x10\x20\x30\x40\x50\x60', float('-inf'),
                    structured={'value': None, 'corrupted_fields': ['value']})
    damaged.raw_bytes = bytes(raw)
    node = LogMerge.Node(0, damaged)
    assert LogMerge.match_kind(node, intact) == 'marker'
    a, b = log_of(boot(T0 - 50)), log_of(boot(T0 - 50), name='b.bin', content=b'other')
    for log, e in ((a, damaged), (b, intact)):
        e.entry_number, e.log_index, e.order_key = 5, 4, (float(T0), True, 4)
        log._processed_entries.insert(0, e)
    kept = [e for e in merge_log_data([a, b])._get_processed_entries() if e.raw_timestamp == T0]
    assert len(kept) == 1 and kept[0].structured_data == {'value': 1}


def test_marker_rule_needs_the_marker():
    a = entry(0, 'clock', T0, b'\x10\x20\x30\x40\x50\x60', float('-inf'))
    b = entry(0, 'clock', T0, b'\x10\x20\x31\x40\x50\x60', float('-inf'))
    assert not LogMerge.marker_damage_only(a.raw_bytes, b.raw_bytes)


@pytest.mark.parametrize('other, error', [
    (dict(vin=VIN_B), MismatchingVinError),
    (dict(board=LogFile.log_type_bms, bms='TESTBMS0001'), MergeRefusedError),
    (dict(platform='gen3'), MergeRefusedError),
    (dict(vin=None), MergeRefusedError),
])
def test_refused_when_not_the_same_board(other, error):
    a = log_of(boot(T0))
    with pytest.raises(error):
        merge_log_data([a, log_of(boot(T0), name='b.bin', **other)])


def test_two_packs_never_merge():
    bms = dict(board=LogFile.log_type_bms, vin_source='filename')
    a = log_of(boot(T0), bms='TESTBMS0001', pack='TESTPACK01', **bms)
    with pytest.raises(MergeRefusedError):
        merge_log_data([a, log_of(boot(T0), name='b.bin', bms='TESTBMS0002', pack='TESTPACK02', **bms)])
    with pytest.raises(MergeRefusedError):
        merge_log_data([a, log_of(boot(T0), name='b.bin', **bms)])    # no serial: pack unknown
    same = log_of(boot(T0 + 100), name='b.bin', bms='TESTBMS0001', pack='TESTPACK01', content=b'other', **bms)
    assert merge_log_data([a, same]).entries_count == 8


def test_vin_source_of_the_merged_header():
    a = log_of(boot(T0), vin_source='filename')
    b = log_of(boot(T0 + 100), name='b.bin', content=b'other')
    assert merge_log_data([a, b]).vin_source == 'header'
    assert merge_log_data([a, a]).vin_source == 'filename'


def test_plus_and_plus_equals():
    a = log_of(boot(T0))
    b = log_of(boot(T0 + 100), name='b.bin', content=b'other')
    c = a + b
    a2 = a
    a2 += b
    assert shape(c) == shape(a2) and c.entries_count == 8
    assert shape(sum([a, b])) == shape(c)


def test_merged_output_name():
    assert generate_merged_output_name(['x.bin', 'y.bin'], 'json', vin=VIN_A).startswith(VIN_A + '_merged_2files_')
    assert generate_merged_output_name(['%s_MBB.bin' % VIN_A, 'x_%s_MBB.bin' % VIN_A]).startswith(VIN_A + '_merged_')
    assert generate_merged_output_name(['538AAAAAAAAAAAAAA_MBB.bin', '538AAAAAAAAAAAAAA_MBB.bin']).startswith('Unknown_merged_')


def test_json_source_fields_only_in_a_merge(tmp_path):
    a = log_of(boot(T0))
    b = log_of(boot(T0 + 100), name='b.bin', content=b'other')
    a.emit_json_decoding(str(tmp_path / 'one.txt'))
    one = json.load(open(tmp_path / 'one.json'))
    assert 'source_files' not in one['log_info'] and 'source_file' not in one['entries'][0]
    merge_log_data([a, b]).emit_json_decoding(str(tmp_path / 'two.txt'))
    two = json.load(open(tmp_path / 'two.json'))
    assert [x['entries'] for x in two['log_info']['source_files']] == [4, 4]
    assert {(e['source_file'], e['source_entry_number']) for e in two['entries']} >= {(0, 1), (1, 4)}
    assert sorted(e['entry_number'] for e in two['entries']) == list(range(1, 9))


def test_merged_entry_numbers_run_along_the_time_line():
    # each download stores its newest entry first, where the ring buffer wraps
    a = log_of([('clock', T0 + 30, b'\x13')] + [('clock', T0 + 10 * k, bytes([0x10 + k])) for k in range(3)], 'a.bin')
    b = log_of([('clock', T0 + 50, b'\x15')] + [('clock', T0 + 10 * k, bytes([0x10 + k])) for k in range(2, 5)], 'b.bin')
    m = merge_log_data([a, b])
    out = m._get_processed_entries()
    assert [e.raw_timestamp for e in out] == [T0 + 50, T0 + 40, T0 + 30, T0 + 20, T0 + 10, T0]
    assert [e.entry_number for e in out] == [6, 5, 4, 3, 2, 1]


def test_merged_entry_numbers_keep_write_order_within_one_second():
    spec = [('clock', T0, b'\x01'), ('clock', T0, b'\x02'), ('clock', T0, b'\x03'), ('uptime', 0, b'\x04'),
            ('clock', T0 + 9, b'\x05')]
    a = log_of(spec, 'a.bin')
    b = log_of(spec[:4], 'b.bin')
    m = merge_log_data([a, b])
    by_payload = {e.raw_bytes[-1]: e.entry_number for e in m._get_processed_entries()}
    assert [by_payload[k] for k in (1, 2, 3, 4, 5)] == [1, 2, 3, 4, 5]


DAY = 86400
BMS = dict(board=LogFile.log_type_bms, vin_source='filename')


def ride(t, first=0x20):
    """A few clock entries from t on, a minute apart."""
    return [('clock', t + 60 * k, bytes([first + k])) for k in range(3)]


def test_source_files_give_each_file_its_own_header(tmp_path):
    a = log_of(boot(T0), name='a.bin')
    a.header_info.update([('Serial number', 'TESTMBB0001'), ('Model', 'TESTMODEL'), ('Firmware rev.', 40),
                          ('Board rev.', 3)])
    b = log_of(boot(T0 + 100), name='b.bin', content=b'other')
    b.header_info.update([('Serial number', 'TESTMBB0002'), ('Model', 'TESTMODEL'), ('Firmware rev.', 41)])
    merge_log_data([a, b]).emit_json_decoding(str(tmp_path / 'm.txt'))
    sf = json.load(open(tmp_path / 'm.json'))['log_info']['source_files']
    assert [(x['serial'], x['firmware_rev'], x['board_rev'], x['model']) for x in sf] == \
        [('TESTMBB0001', 40, 3, 'TESTMODEL'), ('TESTMBB0002', 41, 'Unknown', 'TESTMODEL')]
    assert all('pack_serial' not in x for x in sf)
    c = log_of(ride(T0), name='c_BMS0.bin', bms='TESTBMS0001', pack='TESTPACK01', **BMS)
    d = log_of(ride(T0 + 2 * DAY), name='d_BMS0.bin', bms='TESTBMS0001', content=b'other', **BMS)
    merge_log_data([c, d]).emit_json_decoding(str(tmp_path / 'p.txt'))
    sf = json.load(open(tmp_path / 'p.json'))['log_info']['source_files']
    assert [(x['serial'], x.get('pack_serial')) for x in sf] == [('TESTBMS0001', 'TESTPACK01'), ('TESTBMS0001', None)]


def test_a_replaced_pack_merges():
    old = log_of(ride(T0), name='x_BMS0_1.bin', bms='TESTBMS0001', pack='TESTPACK01', **BMS)
    old2 = log_of(ride(T0 + DAY), name='x_BMS0_2.bin', bms='TESTBMS0001', pack='TESTPACK01', content=b'2', **BMS)
    new = log_of(ride(T0 + 30 * DAY), name='x_BMS0_3.bin', bms='TESTBMS0002', pack='TESTPACK02', content=b'3', **BMS)
    m = merge_log_data([new, old, old2])
    assert m.entries_count == 9
    # the BMS board of one pack replaced, then the whole pack: a chain of three serials
    board = log_of(ride(T0 + 10 * DAY), name='x_BMS0_4.bin', bms='TESTBMS0003', pack='TESTPACK01', content=b'4', **BMS)
    assert merge_log_data([old, board, new]).entries_count == 9


@pytest.mark.parametrize('names, starts, why', [
    (('x_BMS0.bin', 'x_BMS1.bin'), (T0, T0 + 30 * DAY), 'file names mark pack 1 and pack 2'),
    (('x_BMS.bin', 'x_BmsD1.bin'), (T0, T0 + 30 * DAY), 'file names mark pack 1 and pack 2'),
    (('a.bin', 'b.bin'), (T0, T0 + 60), 'log at the same time'),
])
def test_two_packs_at_once_are_refused(names, starts, why):
    a = log_of(ride(starts[0]), name=names[0], bms='TESTBMS0001', pack='TESTPACK01', **BMS)
    b = log_of(ride(starts[1]), name=names[1], bms='TESTBMS0002', pack='TESTPACK02', content=b'2', **BMS)
    with pytest.raises(MergeRefusedError, match='two packs of one bike') as e:
        merge_log_data([a, b])
    assert why in str(e.value)


ONE_AM = T0 - T0 % DAY + 3600


@pytest.mark.parametrize('second, why', [
    (ride(ONE_AM + 7200), 'on the same day'),
    ([('uptime', 5, b'\x30'), ('uptime', 9, b'\x31')], 'no clock times'),
])
def test_unclear_serial_changes_are_refused(second, why):
    a = log_of(ride(ONE_AM), name='a.bin', bms='TESTBMS0001', **BMS)
    b = log_of(second, name='b.bin', bms='TESTBMS0002', content=b'2', **BMS)
    with pytest.raises(MergeRefusedError, match='do not show one pack replacing the other') as e:
        merge_log_data([a, b])
    assert why in str(e.value)


def test_one_serial_merges_whatever_the_file_names_say():
    a = log_of(ride(T0), name='x_BMS0.bin', bms='TESTBMS0001', pack='TESTPACK01', **BMS)
    b = log_of(ride(T0) + ride(T0 + DAY), name='x_BMS1.bin', bms='TESTBMS0001', pack='TESTPACK01', content=b'2', **BMS)
    assert merge_log_data([a, b]).entries_count == 6


def test_a_control_byte_is_not_a_serial():
    a = log_of(ride(T0), name='a.bin', bms='TESTBMS0001', **BMS)
    b = log_of(ride(T0 + 30 * DAY), name='b.bin', pack='\x05', content=b'2', **BMS)
    with pytest.raises(MergeRefusedError, match='gives no BMS or pack serial'):
        merge_log_data([a, b])


@pytest.mark.parametrize('name, platform, slot', [
    ('538TESTA4NAB00001_BMS0_2020-01-11.bin', 'legacy', 0),
    ('538TESTA4NAB00001_BmsD1_2020-01-11.bin', 'legacy', 1),
    ('538TESTA4NAB00001_BMS_2020-01-11.bin', 'legacy', 0),
    ('538TESTA4NAB00001_MBB_2020-01-11.bin', 'legacy', None),
    ('20200101_10.00_538TESTA4NAB00001_BMS1.bin', 'gen3', 0),
    ('20200101_10.00_538TESTA4NAB00001_BMS2.bin', 'gen3', 1),
    ('20200101-10.00-538TESTA4NAB00001-11.bin', 'gen3', 1),
    ('20200101_10.00_538TESTA4NAB00001_10.bin', 'gen3', 0),
])
def test_pack_slot_from_name(name, platform, slot):
    assert pack_slot_from_name(name, platform) == slot
