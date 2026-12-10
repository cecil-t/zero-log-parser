"""bms_faults byte 0 in the Gen3 BMS 0x4B/0x4C/0x4D records: the datasheet's
fault bits, and the field withheld when its unwritten bytes 1-7 hold other
bytes. Invented values only."""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2


def _payload(message_type, length, faults=0, high=b''):
    shift = Gen2.BMS_CELL_TELEMETRY_TIERS[message_type][0]
    p = bytearray(length)
    struct.pack_into('<I', p, 0, 250_000)
    p[4], p[5] = 9, 1
    b = 14 + shift
    struct.pack_into('<HHH', p, b, 3700, 3690, 3720)
    p[b + 6] = 55
    struct.pack_into('<i', p, b + 7, 1500)
    p[b + 11] = 20
    p[26 + shift:30 + shift] = b'\xd8\xf3\x07\x0e'
    p[30 + shift] = faults
    p[31 + shift:31 + shift + len(high)] = high
    p[b + 24] = 7
    if b + 28 <= length:
        p[b + 25:b + 28] = (104_000).to_bytes(3, 'little')
    return p


def _decode(message_type, length, **kw):
    return Gen2.bms_cell_telemetry(message_type, _payload(message_type, length, **kw))['structured_data']


def test_fault_bits_take_the_datasheet_names():
    sd = _decode(0x4b, 43, faults=0x04)
    assert sd['bms_faults'] == 4 and sd['bms_faults_active'] == 'Contactor'
    sd = _decode(0x4d, 69, faults=0x69)
    assert sd['bms_faults'] == 0x69
    assert sd['bms_faults_active'] == 'Logging, Charge, Current sensor, Temperature sensor'
    sd = _decode(0x4c, 63, faults=0x82)
    assert sd['bms_faults_active'] == 'Precharge, bit 7'


def test_bit_7_is_named_by_the_firmware_family():
    def run(faults, part):
        sd = _decode(0x4b, 43, faults=faults)
        Gen2.name_bms_fault_bit_7([(0, {'message_type': '0x4B', 'structured_data': sd}, 1)], part)
        return sd['bms_faults_active']
    assert run(0x84, '75-08156') == 'Contactor, Power supply'
    assert run(0x80, '75-08156 ') == 'Power supply'
    assert run(0x82, '75-08274') == run(0x82, '75-08384') == 'Precharge, Temperature sensor alert'
    assert run(0x84, None) == run(0x84, '40-08201') == 'Contactor, bit 7'
    assert run(0x04, '75-08156') == 'Contactor'


def test_no_fault_reads_none_and_placeholder_bytes_are_no_data():
    assert _decode(0x4b, 45)['bms_faults_active'] == 'none'
    for b in (0xf0, 0xff):
        sd = _decode(0x4d, 71, faults=b)
        assert sd['bms_faults'] is None and sd['bms_faults_active'] is None


def _collected(message_type, payload):
    sd = Gen2.bms_cell_telemetry(message_type, payload)['structured_data']
    return [(0, {'message_type': '0x%X' % message_type, 'structured_data': sd}, 0)], sd


def test_other_bytes_in_the_unwritten_bytes_withhold_the_field():
    collected, sd = _collected(0x4b, _payload(0x4b, 43, faults=0x1f, high=b'\x74\x01\x00\x00\x18\xd8\xf3'))
    assert Gen2.withhold_unwritten_faults(collected) == 1
    assert sd['bms_faults'] is None and sd['bms_faults_active'] is None
    assert set(sd['corrupted_fields']) == {'bms_faults', 'bms_faults_active'}
    assert sd['state_of_charge_percent'] == 55


def test_a_page_marker_over_the_unwritten_bytes_does_not_count():
    for high in (b'\x00\xf0\xff\x00', b'\x00\x00\x00\x00\x00\x00\xf0', b'\xff\x00', b'\x00\x00\xf0\xff\x00\x00\x00'):
        collected, sd = _collected(0x4d, _payload(0x4d, 69, faults=0x04, high=high))
        assert Gen2.withhold_unwritten_faults(collected) == 0, high
        assert sd['bms_faults_active'] == 'Contactor'
