"""Gen3 BMS discharge overcurrent set and clear entries (0x4F, 0x51, 0x53,
0x7B at 28 bytes): the datasheet's fields, events and BMS-only registration.
Invented values only."""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2, LogFile


def _payload(current=150):
    p = bytearray(28)
    struct.pack_into('<IBB', p, 0, 312_000, 40, 0x03)
    struct.pack_into('<hhhhhHHHHhbb', p, 6, current, current + 4, current + 2, 1990, 2010, 60, 90, 120, 1500, 3650, 21, 24)
    return p


def test_fields_and_events():
    for t, event in ((0x4f, 'BMS Discharge Overcurrent Fault Set'),
                     (0x53, 'BMS Discharge Overcurrent Fault Cleared'),
                     (0x51, 'BMS Severe Discharge Overcurrent Fault Set'),
                     (0x7b, 'BMS Severe Discharge Overcurrent Fault Cleared')):
        e = Gen2.bms_overcurrent_fault(t, _payload())
        sd = e['structured_data']
        assert e['event'] == event
        assert e['log_level'] == ('INFO' if event.endswith('Cleared') else 'ERROR')
        assert (sd['pack_current_min_a'], sd['pack_current_max_a'], sd['pack_current_avg_a']) == (150, 154, 152)
        assert (sd['cur_sensor0_mv'], sd['cur_sensor1_mv']) == (1990, 2010)
        assert (sd['max_allowed_amps'], sd['oc_limit_1_a'], sd['oc_limit_2_a'], sd['oc_limit_3_a']) == (60, 90, 120, 1500)
        assert (sd['trigger_cell_mv'], sd['min_cell_temp_c'], sd['max_cell_temp_c']) == (3650, 21, 24)
        assert 'raw_hex' not in sd


def test_a_current_is_shown_as_logged():
    sd = Gen2.bms_overcurrent_fault(0x4f, _payload(current=-310))['structured_data']
    assert sd['pack_current_min_a'] == -310 and sd['pack_current_avg_a'] == -308


def test_other_lengths_stay_raw():
    assert Gen2.bms_overcurrent_fault(0x4f, _payload()[:24]).get('structured_data') is None
    assert Gen2.bms_overcurrent_fault(0x4f, _payload() + b'\x00').get('structured_data') is None


def test_registered_for_gen3_bms_logs_only():
    bms = Gen2._entry_parsers(LogFile.log_type_bms, gen3_text=True)
    mbb = Gen2._entry_parsers(LogFile.log_type_mbb, gen3_text=True)
    for t in (0x4f, 0x51, 0x53, 0x7b):
        assert bms[t](_payload())['event'] == Gen2.BMS_OVERCURRENT_EVENTS[t]
    assert mbb[0x4f] == Gen2.queue_full and 0x7b not in mbb
    assert Gen2.MARKER_REPAIR_OTHER_LENGTHS[0x7b] == (28,)
