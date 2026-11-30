"""Classic BMS Discharge level, Charged To Full and Discharged To Low: a pack
temperature of -126 C or 127 C is no reading and is null; the BMS board
temperature and every other value stay. Invented values only."""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2

P = Gen2._entry_parsers('BMS')


def _record(pack_temp, bms_temp=31):
    x = bytearray(0x16)
    struct.pack_into('<HHbbIBIBi', x, 0, 3_700, 3_712, pack_temp, bms_temp, 12_000_000, 60, 104_100, 3, -1_250_000)
    struct.pack_into('<H', x, 0x14, 3_705)
    return x


def test_not_read_values():
    for t in (0x03, 0x04, 0x06):
        for value in (-126, 127):
            sd = P[t](_record(value))['structured_data']
            assert sd['pack_temp_celsius'] is None and sd['bms_temp_celsius'] == 31
            assert 'corrupted_fields' not in sd


def test_other_values_kept():
    for value in (-12, 0, 25, 69, -125, 126):
        assert P[0x03](_record(value))['structured_data']['pack_temp_celsius'] == value
