"""Type 0x02 in a BMS log is a text line (the battery's self-test and cell
checks): the event is the message and its level comes from the text rules.
A payload that is not text stays undecoded as Unknown Type 2, without the
MBB's "High Throttle Disable" name. MBB logs and logs of unknown type are
not affected. Invented values only."""
import logging
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2, LogFile


def _parse(payload, log_type=LogFile.log_type_bms, message_type=0x02):
    body = bytes([message_type]) + struct.pack('<I', 1_600_000_000) + bytes(payload)
    raw = bytearray([0xb2, len(body) + 2]) + bytearray(body)
    _length, entry, _ = Gen2.parse_entry(raw, 0, 0, logging.getLogger('t'), log_type=log_type)
    return entry


def test_text_line_is_the_event():
    entry = _parse(b'Cell  7 load disturbance too High (248 mV) max=211 mV')
    assert entry['event'] == 'Cell  7 load disturbance too High (248 mV) max=211 mV'
    assert entry['message_type'] == '0x2'
    assert entry['log_level'] == 'INFO'


def test_level_from_the_text_rules():
    assert _parse(b'EEPROM Test Failed')['log_level'] == 'ERROR'


def test_last_character_is_kept():
    assert _parse(b'Cell 12 too Low (2871 mV)')['event'] == 'Cell 12 too Low (2871 mV)'


def test_trailing_terminators_dropped():
    for tail in (b'\n', b'\r\n', b'\x00'):
        entry = _parse(b'Pack Thermistor 3 is invalid -100C' + tail)
        assert entry['event'] == 'Pack Thermistor 3 is invalid -100C'


def test_not_text_stays_undecoded_without_the_mbb_name():
    for payload in (b'\xff' * 40, b'', b'Cell 9 load distur\x00bance too Low', b'\x12\x34\x56\x05'):
        entry = _parse(payload)
        assert entry['event'] == 'Unknown Type 2'
        assert 'structured_data' not in entry
        assert entry['conditions'].startswith('Raw data:') or entry['conditions'] == 'No additional data'


def test_other_log_types_and_types_unchanged():
    for log_type in (LogFile.log_type_mbb, LogFile.log_type_unknown, None):
        assert _parse(b'EEPROM Test Failed', log_type=log_type)['event'] != 'EEPROM Test Failed'
    assert 0x02 not in Gen2._entry_parsers(LogFile.log_type_bms)
    entry = _parse(b'EEPROM Test Failed', message_type=0x3f)
    assert entry['event'] != 'EEPROM Test Failed'
