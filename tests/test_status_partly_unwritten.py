"""Classic MBB Riding and Disarmed rows: SOC 0 on a pack of 100 V or more
while both pack temperatures are the -100 C no-reading value is no SOC
reading; a pack under 50 V next to an SOC over 10% is no pack reading.
Invented values only."""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2

P = Gen2._entry_parsers()


def _status(t, soc, pack_mv, ph=-100, pl=-100, odo=10_500):
    p = bytearray(27)
    struct.pack_into('<bbHIhhH', p, 0, ph, pl, soc, pack_mv, -100, -100, 0)
    struct.pack_into('<hB', p, 0x10, 0, 0x01)
    struct.pack_into('<hhI', p, 0x13, 0, 21, odo)
    return P[t](p)['structured_data']


def test_soc_zero_full_pack_battery_not_reporting():
    for t in (0x2c, 0x3c):
        for pl in (-100, 127):
            sd = _status(t, 0, 108_740, pl=pl)
            assert sd['state_of_charge_percent'] is None and sd['pack_voltage_volts'] == 108.74
            assert 'corrupted_fields' not in sd


def test_soc_zero_kept_when_temperatures_read_or_pack_lower():
    for t in (0x2c, 0x3c):
        assert _status(t, 0, 108_740, ph=24, pl=23)['state_of_charge_percent'] == 0
        assert _status(t, 0, 92_100)['state_of_charge_percent'] == 0


def test_low_pack_next_to_real_soc():
    for t in (0x2c, 0x3c):
        for pack in (130, 43_385):
            sd = _status(t, 84, pack, ph=28, pl=27)
            assert sd['pack_voltage_volts'] is None and sd['state_of_charge_percent'] == 84
        assert _status(t, 8, 43_385, ph=28, pl=27)['pack_voltage_volts'] == 43.385
        assert _status(t, 84, 98_300, ph=28, pl=27)['pack_voltage_volts'] == 98.3


def test_odometer_zero_left_as_read():
    assert _status(0x2c, 84, 108_500, ph=28, pl=27, odo=0)['odometer_km'] == 0
