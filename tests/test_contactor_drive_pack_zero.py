"""Contactor drive turned on (BMS type 0x18): the pack voltage of the
battery's own cells cannot be 0 V, so a 0 there is no reading; the switched
voltage is none either when it is also 0, and the duty cycle when all three
are 0. Invented values only."""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2

P = Gen2._entry_parsers('BMS')


def _drive(pack_mv, switched_mv, duty):
    return P[0x18](struct.pack('<BIIBxxx', 1, pack_mv, switched_mv, duty))['structured_data']


def test_pack_zero_with_switched_and_duty():
    sd = _drive(0, 236, 41)
    assert sd['pack_voltage_volts'] is None and sd['pack_voltage_millivolts'] is None
    assert sd['voltage_difference_volts'] is None
    assert sd['switched_voltage_volts'] == 0.236 and sd['duty_cycle_percent'] == 41
    assert 'corrupted_fields' not in sd


def test_pack_and_switched_zero():
    sd = _drive(0, 0, 38)
    assert sd['pack_voltage_volts'] is None and sd['switched_voltage_volts'] is None
    assert sd['switched_voltage_millivolts'] is None and sd['duty_cycle_percent'] == 38


def test_whole_block_zero():
    sd = _drive(0, 0, 0)
    assert all(v is None for v in sd.values())


def test_real_pack_with_zero_switched_or_duty_kept():
    sd = _drive(104_200, 0, 0)
    assert sd['pack_voltage_volts'] == 104.2 and sd['switched_voltage_volts'] == 0.0 and sd['duty_cycle_percent'] == 0
