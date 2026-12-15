"""Damaged rows of the classic battery charge events, the SOC adjustment, the
Sevcon precharge failure and "SOC:" text lines: a value no real row of the
type reaches (the Gen2.ROW_DAMAGE_LIMITS bounds) withholds every value of the
row (null, listed in corrupted_fields). Invented values only."""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2

P = Gen2._entry_parsers()


def _withheld(sd, keep=()):
    values = {k: v for k, v in sd.items() if k not in ('corrupted_fields',) + tuple(keep)}
    return all(v is None for v in values.values()) and set(sd['corrupted_fields']) <= set(values)


def _charge_event(low_mv, high_mv, pack_temp, bms_temp, uah, soc, pack_mv):
    return struct.pack('<HHbbIBI', low_mv, high_mv, pack_temp, bms_temp, uah, soc, pack_mv)


def test_charged_to_full_real_row_kept():
    entry = P[0x04](_charge_event(4_150, 4_153, 27, 29, 1_000_000, 100, 116_200))
    sd = entry['structured_data']
    assert 'corrupted_fields' not in sd
    assert sd['pack_voltage_volts'] == 116.2 and sd['voltage_high_cell_volts'] == 4.153
    assert '116.2V' in entry['conditions']


def test_charged_to_full_damaged_row_withheld():
    for record in (_charge_event(11_000, 35_000, 99, 68, 1_200_000_000, 58, 1_986_000_000),  # cells, pack, temp
                   _charge_event(4_020, 4_023, 30, 40, 9_000_000, 90, 28_900_000),         # the pack alone
                   _charge_event(4_100, 4_110, 30, 40, 9_000_000, 180, 115_000),           # the SOC alone
                   _charge_event(4_100, 4_110, -75, 40, 9_000_000, 80, 115_000)):          # the pack temperature
        entry = P[0x04](record)
        sd = entry['structured_data']
        assert entry['event'] == 'Charged To Full' and sd['event_type'] == 'charge_complete'
        assert _withheld(sd, keep=('event_type',))
        assert 'n/a' in entry['conditions'] and 'PV:n/a' in entry['conditions'].replace(' ', '')


def test_discharged_to_low_damaged_row_withheld():
    sd = P[0x06](_charge_event(3_300, 3_320, 20, 25, 40_000_000, 10, 92_400))['structured_data']
    assert 'corrupted_fields' not in sd and sd['state_of_charge_percent'] == 10
    entry = P[0x06](_charge_event(17_000, 18_300, 58, 32, 1_702_000_000, 114, 1_377_000_000))
    assert entry['event'] == 'Discharged To Low'
    assert _withheld(entry['structured_data'], keep=('event_type',))


def test_soc_adjusted_for_voltage():
    real = struct.pack('<IBIBH', 20_000_000, 70, 21_000_000, 72, 3_850)
    sd = P[0x0b](real)['structured_data']
    assert 'corrupted_fields' not in sd and sd['new_state_of_charge_percent'] == 72
    for record in (struct.pack('<IBIBH', 1_543_000_000, 175, 1_560_000_000, 212, 45_500),
                   struct.pack('<IBIBH', 20_000_000, 70, 21_000_000, 72, 6_500)):
        entry = P[0x0b](record)
        assert entry['event'] == 'SOC adjusted for voltage'
        assert _withheld(entry['structured_data'])
        assert 'low cell: n/a' in entry['conditions']


def test_sevcon_precharge_failed():
    entry = P[0x3d](struct.pack('<I', 98_250))
    assert entry['structured_data'] == {'capacitor_voltage_volts': 98.25}
    assert entry['conditions'] == 'vcap: 98.250V. Restarting Sevcon.'
    entry = P[0x3d](struct.pack('<I', 540_692_294))
    assert entry['structured_data']['capacitor_voltage_volts'] is None
    assert entry['structured_data']['corrupted_fields'] == ['capacitor_voltage_volts']
    assert entry['conditions'] == 'vcap: n/aV. Restarting Sevcon.'


def _soc_line(text):
    return P[0xfd](text.encode('ascii') + b'\x00')


def test_soc_text_line_real_kept():
    entry = _soc_line('SOC:11000,43000,29000,114800,74,74,74,1,3843,3841,3840,732')
    sd = entry['structured_data']
    assert entry['event'] == 'SOC Data' and 'corrupted_fields' not in sd
    assert sd['soc_percent_1'] == 74 and sd['voltage_max_volts'] == 3.843


def test_soc_text_line_damaged_withheld():
    # a cut line: the numbers after the cut fall into the wrong places
    entry = _soc_line('SOC:11000,43000,29000,114800,74,74,74,1,384384,43785,29848,732')
    sd = entry['structured_data']
    assert entry['event'] == 'SOC Data' and _withheld(sd)
    assert entry['conditions'].startswith('SOC:11000')
    # the compact form: only the SOC values are tested
    entry = _soc_line('SOC:13000,52000,8500,26000,68,74,758,7')
    assert _withheld(entry['structured_data'])
    entry = _soc_line('SOC:13000,52000,8500,26000,68,74,75,2644')
    assert 'corrupted_fields' not in entry['structured_data']
