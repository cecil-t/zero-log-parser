"""Gen3 BMS power supply fault set and clear entries (0x70, 0x71 at 20
bytes): the datasheet's fields, events, levels and BMS-only registration.
Invented values only."""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2, LogFile


def _payload(v12=13520, pack9=0):
    p = bytearray(20)
    struct.pack_into('<IBB', p, 0, 425_000, 12, 0x02)
    struct.pack_into('<hhBhBhhh', p, 6, v12, v12 - 380, 1, 5098, 1, 3291, pack9, 4950)
    return p


def test_fields_events_and_levels():
    for t, event, level in ((0x70, 'BMS Power Supply Fault Set', 'ERROR'),
                            (0x71, 'BMS Power Supply Fault Cleared', 'INFO')):
        e = Gen2.bms_power_supply_fault(t, _payload())
        sd = e['structured_data']
        assert (e['event'], e['log_level']) == (event, level)
        assert (sd['subsecond_us'], sd['sequence'], sd['marker']) == (425_000, 12, 2)
        assert (sd['supply_12v_mv'], sd['supply_12v_out_mv']) == (13520, 13140)
        assert (sd['supply_5v_good'], sd['bmu_5v_mv'], sd['supply_3v3_good'], sd['bmu_3v3_mv']) == (1, 5098, 1, 3291)
        assert (sd['pack_9v_mv'], sd['supply_5v_mv']) == (0, 4950)
        assert 'raw_hex' not in sd


def test_negative_supply_shown_as_read():
    assert Gen2.bms_power_supply_fault(0x70, _payload(v12=-120))['structured_data']['supply_12v_mv'] == -120


def test_other_lengths_and_bad_subsecond_stay_raw():
    assert Gen2.bms_power_supply_fault(0x70, _payload()[:19]).get('structured_data') is None
    assert Gen2.bms_power_supply_fault(0x70, _payload() + b'\x00').get('structured_data') is None
    p = _payload()
    struct.pack_into('<I', p, 0, Gen2.FST_SUBSECOND_MAX_US + 1)
    assert Gen2.bms_power_supply_fault(0x71, p).get('structured_data') is None


def test_erased_tail_withheld():
    p = _payload()
    p[10:] = b'\xff' * 10
    sd = Gen2.bms_power_supply_fault(0x70, p)['structured_data']
    assert sd['supply_12v_mv'] == 13520 and sd['supply_12v_out_mv'] == 13140
    assert sd['bmu_5v_mv'] is None and sd['supply_5v_mv'] is None
    assert 'supply_5v_good' in sd['corrupted_fields']


def test_registered_for_gen3_bms_logs_only():
    bms = Gen2._entry_parsers(LogFile.log_type_bms, gen3_text=True)
    mbb = Gen2._entry_parsers(LogFile.log_type_mbb, gen3_text=True)
    for t in (0x70, 0x71):
        assert bms[t](_payload())['event'] == Gen2.BMS_POWER_SUPPLY_EVENTS[t]
        assert t not in mbb
        assert Gen2.MARKER_REPAIR_OTHER_LENGTHS[t] == (20,)
