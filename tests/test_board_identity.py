"""Board type and platform settled from the header, the entry types, the
layout and the file name (LogData.settled_identity), and how
check_same_board uses them. Invented VINs and serials only."""
import os, sys
import pytest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from zero_log_parser import LogFile, MergeRefusedError, merge_log_data
from test_log_merge import log_of, T0

SERIAL_A = 'TESTBMS000001'     # invented
PACK_A = 'TP000001'            # invented


def typed(log, message_type, header_board=None, name_board=None):
    """log with every entry of message_type, the header giving header_board
    and the file name name_board."""
    for e in log._processed_entries:
        e.message_type = '0x%02X' % message_type
    log.log_file.get_header_log_type = lambda: header_board
    log.log_file.get_filename_log_type = lambda: name_board
    return log


def spec(n, start=T0):
    return [('clock', start + 10 * k, bytes([k % 256, k // 256])) for k in range(n)]


def test_entry_types_settle_an_unknown_board():
    a = typed(log_of(spec(12), board=LogFile.log_type_unknown), 0x2c, name_board='MBB')
    s = a.settled_identity()
    assert (s['board'], s['board_from'], s['unclear']) == ('MBB', ['entry types'], None)
    assert a.output_log_type() == 'MBB'


def test_unknown_board_files_merge_and_the_merge_says_mbb():
    a = typed(log_of(spec(12), name='a.bin', board=LogFile.log_type_unknown), 0x2c)
    b = typed(log_of(spec(12, T0 + 1000), name='b.bin', board=LogFile.log_type_unknown), 0x2c)
    m = merge_log_data([a, b])
    assert m.entries_count == 24
    assert m.output_log_type() == 'MBB' and m.output_platform() == 'legacy'


def test_file_name_only_when_the_records_give_nothing():
    # 0xfd is written by both boards: the records give no board type
    a = typed(log_of(spec(12), board=LogFile.log_type_unknown), 0xfd, name_board='BMS')
    s = a.settled_identity()
    assert (s['board'], s['board_from']) == ('BMS', ['file name'])
    # the single-file title does not take the board from the file name alone
    assert a.output_log_type() == LogFile.log_type_unknown


def test_file_name_does_not_override_the_records():
    a = typed(log_of(spec(12), board=LogFile.log_type_unknown), 0x2c, name_board='BMS')
    assert a.settled_identity()['board'] == 'MBB'


def test_too_few_entries_give_no_board():
    a = typed(log_of(spec(5), board=LogFile.log_type_unknown), 0x2c)
    assert a.settled_identity()['board'] is None


def test_disagreeing_sources_are_refused():
    a = typed(log_of(spec(12), name='a.bin', board=LogFile.log_type_bms, bms=SERIAL_A), 0x2c, header_board='BMS')
    b = typed(log_of(spec(12, T0 + 1000), name='b.bin', board=LogFile.log_type_bms, bms=SERIAL_A), 0x03,
              header_board='BMS')
    assert a.settled_identity()['unclear'] == 'board type: header says BMS, entry types says MBB'
    with pytest.raises(MergeRefusedError, match=r'a\.bin: what it holds is unclear, its records disagree '
                                                r'\(board type: header says BMS, entry types says MBB\)'):
        merge_log_data([a, b])


def test_nothing_gives_a_board_type_refused():
    a = typed(log_of(spec(12), name='a.bin', board=LogFile.log_type_unknown), 0xfd)
    b = typed(log_of(spec(12, T0 + 1000), name='b.bin'), 0x2c, header_board='MBB')
    with pytest.raises(MergeRefusedError, match=r'a\.bin: its board type \(MBB or BMS\) is unknown'):
        merge_log_data([a, b])


def test_nothing_gives_a_platform_refused():
    a = typed(log_of(spec(5), name='a.bin', platform=None), 0x2c, header_board='MBB')
    b = typed(log_of(spec(12, T0 + 1000), name='b.bin'), 0x2c, header_board='MBB')
    assert a.settled_identity()['platform'] is None
    with pytest.raises(MergeRefusedError, match=r'a\.bin: its platform \(legacy or Gen3\) is unknown'):
        merge_log_data([a, b])


def test_layout_settles_the_platform():
    a = typed(log_of(spec(5), platform=None, content=b'\x00' * 16 + b'\xa2\xa2\xa2\xa2'), 0x2c,
              header_board='MBB')
    assert (a.settled_identity()['platform'], a.settled_identity()['platform_from']) == ('legacy', ['layout'])


def test_entry_types_settle_a_battery_but_the_pack_serial_rule_still_applies():
    a = typed(log_of(spec(12), name='a_BMS.bin', board=LogFile.log_type_unknown), 0x03)
    b = typed(log_of(spec(12, T0 + 1000), name='b_BMS.bin', board=LogFile.log_type_bms, bms=SERIAL_A, pack=PACK_A),
              0x03, header_board='BMS')
    assert a.settled_identity()['board'] == 'BMS'
    with pytest.raises(MergeRefusedError, match=r'a_BMS\.bin: it gives no BMS or pack serial'):
        merge_log_data([a, b])


def test_entry_types_settle_a_battery_that_gives_its_serial():
    a = typed(log_of(spec(12), name='a_BMS.bin', board=LogFile.log_type_unknown, bms=SERIAL_A, pack=PACK_A), 0x03)
    b = typed(log_of(spec(12, T0 + 1000), name='b_BMS.bin', board=LogFile.log_type_bms, bms=SERIAL_A, pack=PACK_A),
              0x03, header_board='BMS')
    m = merge_log_data([a, b])
    assert m.output_log_type() == 'BMS'
    assert [s['serial'] for s in m.source_files] == [SERIAL_A, SERIAL_A]


def test_build_date_at_0x00d_is_not_a_board_type(tmp_path):
    # the 131,072-byte layout: a1a1a1a1 and the build date from 0x004, so
    # 0x00d holds part of the date
    buf = bytearray(0x20000)
    buf[0:4] = b'\xa1\xa1\xa1\xa1'
    buf[4:24] = b'Jun  9 2016 15:37:04'
    path = tmp_path / 'TEST_MBB_2018-09-18.bin'
    path.write_bytes(bytes(buf))
    lf = LogFile(str(path))
    assert lf.log_type == LogFile.log_type_unknown     # unchanged: the decode keeps using it
    assert lf.get_header_log_type() is None
    assert lf.get_filename_log_type() == 'MBB'


def test_header_magic_is_the_header_board(tmp_path):
    buf = bytearray(0x1000)
    buf[0:4] = b'BMS\x00'
    path = tmp_path / 'TEST_MBB.bin'
    path.write_bytes(bytes(buf))
    lf = LogFile(str(path))
    assert lf.get_header_log_type() == 'BMS' == lf.log_type
    assert lf.get_filename_log_type() == 'MBB'


def test_two_marks_in_the_name_give_no_board(tmp_path):
    path = tmp_path / 'TEST_MBB_BMS.bin'
    path.write_bytes(bytes(0x1000))
    assert LogFile(str(path)).get_filename_log_type() is None
