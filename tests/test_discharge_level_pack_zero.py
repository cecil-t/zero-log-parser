"""Discharge level (BMS type 0x03): a pack under 1 V next to cells of 2.0 V
or more is no reading (the cells are the battery's own), so the pack is
null and the cells stay. Invented values only."""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2

P = Gen2._entry_parsers('BMS')


def _level(low, high, pack_mv, unloaded=3_700, soc=40, current_ua=-3_550_000):
    x = bytearray(0x16)
    struct.pack_into('<HHbbIBIBi', x, 0, low, high, 24, 30, 12_000_000, soc, pack_mv, 1, current_ua)
    struct.pack_into('<H', x, 0x14, unloaded)
    return P[0x03](x)['structured_data']


def test_pack_zero_next_to_real_cells():
    for pack in (0, 2, 198):
        sd = _level(3_836, 3_847, pack)
        assert sd['pack_voltage_volts'] is None and sd['pack_voltage_mv'] is None
        assert sd['voltage_low_cell_volts'] == 3.836 and sd['state_of_charge_percent'] == 40
        assert 'corrupted_fields' not in sd


def test_low_pack_kept_when_cells_are_low_or_absent():
    sd = _level(1_001, 1_888, 0)
    assert sd['pack_voltage_mv'] == 0
    sd = _level(0, 0, 0, unloaded=0)
    assert sd['pack_voltage_mv'] == 0
    sd = _level(1_001, 1_888, 33_218)
    assert sd['pack_voltage_volts'] == 33.218
