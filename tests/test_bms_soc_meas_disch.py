"""soc_meas_disch_pct in the Gen3 BMS 0x4C and 0x4D records (the datasheet's
SOC from measured discharge against the ideal capacity). Invented values."""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2

OFFSETS = {(0x4c, 61): 49, (0x4c, 63): 51, (0x4d, 69): 53, (0x4d, 71): 55}


def _payload(message_type, length, value):
    shift = Gen2.BMS_CELL_TELEMETRY_TIERS[message_type][0]
    p = bytearray(length)
    struct.pack_into('<I', p, 0, 125_000)
    b = 14 + shift
    struct.pack_into('<HHH', p, b, 3650, 3640, 3670)
    p[b + 6] = 48
    p[b + 24] = 7
    p[b + 25:b + 28] = (102_500).to_bytes(3, 'little')
    p[OFFSETS[(message_type, length)]] = value
    return p


def test_read_at_its_offset_in_each_layout():
    for (message_type, length), at in OFFSETS.items():
        sd = Gen2.bms_cell_telemetry(message_type, _payload(message_type, length, 57))['structured_data']
        assert sd['soc_meas_disch_pct'] == 57, (message_type, length)
        assert sd['state_of_charge_percent'] == 48


def test_full_and_empty_are_readings():
    for value in (0, 100):
        sd = Gen2.bms_cell_telemetry(0x4d, _payload(0x4d, 71, value))['structured_data']
        assert sd['soc_meas_disch_pct'] == value


def test_over_100_and_placeholder_bytes_are_not_readings():
    for value in (101, 177, 0xf0, 0xff):
        sd = Gen2.bms_cell_telemetry(0x4c, _payload(0x4c, 61, value))['structured_data']
        assert sd['soc_meas_disch_pct'] is None, value


def test_not_in_the_0x4b_records():
    p = bytearray(45)
    struct.pack_into('<HHH', p, 14, 3650, 3640, 3670)
    assert 'soc_meas_disch_pct' not in Gen2.bms_cell_telemetry(0x4b, p)['structured_data']
