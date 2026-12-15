"""Type 0x02 in a BMS log is a text line (the battery's self-test and cell
checks): the event is the message, its level from the text rules. A payload
that is not text stays undecoded as Unknown Type 2, never with the MBB's
"High Throttle Disable" name. Invented values only."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2, LogFile, event_log_level

BMS = Gen2._entry_parsers(log_type=LogFile.log_type_bms)


def _level(entry):
    return entry.get('log_level') or event_log_level(entry['event'])


def test_text_line_is_the_event():
    entry = BMS[0x02](b'Cell  7 load disturbance too High (248 mV) max=211 mV')
    assert entry['event'] == 'Cell  7 load disturbance too High (248 mV) max=211 mV'
    assert 'structured_data' not in entry and _level(entry) == 'INFO'


def test_level_from_the_text_rules():
    assert _level(BMS[0x02](b'EEPROM Test Failed')) == 'ERROR'


def test_trailing_terminators_dropped():
    assert BMS[0x02](b'Pack Thermistor 3 is invalid -100C\n')['event'] == 'Pack Thermistor 3 is invalid -100C'
    assert BMS[0x02](b'Pack Thermistor 3 is invalid -100C\x00')['event'] == 'Pack Thermistor 3 is invalid -100C'


def test_not_text_stays_undecoded_without_the_mbb_name():
    for payload in (b'\xff' * 40, b'', b'Cell 9 load distur\x00bance too Low', b'\x12\x34\xb2\x05'):
        entry = BMS[0x02](payload)
        assert entry['event'] == 'Unknown Type 2'
        assert 'High Throttle' not in (entry.get('conditions') or '')


def test_mbb_logs_keep_high_throttle_disable():
    for log_type in (LogFile.log_type_mbb, None):
        entry = Gen2._entry_parsers(log_type=log_type)[0x02](b'\x10\x0e')
        assert entry['event'] == 'High Throttle Disable'
        assert entry['structured_data']['thr_voltage_volts'] == 3.6
