"""
Tests for the BMS-side fields added to Gen2.bms_cell_telemetry() beyond the
cell-voltage block: sensor failure byte, report mode, temperature bytes, load
and bus flags, hottest/coldest cell temperature, full-charge capacity and its
twin, charge current limit and the 0x4B fault-flag bytes. Evidence:
analysis/bms_fields_and_text_events.md. Offsets are payload offsets of the
0x4B shape; 0x4C adds 4 and 0x4D adds 8.

Same conventions as the other files in this directory: plain test_*
functions, stdlib only, synthetic in-process buffers, no dataset files.
"""

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2, txt_unit

SHIFT = {0x4b: 0, 0x4c: 4, 0x4d: 8}
VARIANTS = [(0x4b, 43), (0x4b, 45), (0x4c, 61), (0x4c, 63), (0x4d, 69), (0x4d, 71)]
LONG = {(0x4b, 45), (0x4c, 63), (0x4d, 71)}


def _payload(message_type, length, **bytes_at):
    """A valid payload (sub-second 123000, sequence 5, marker 1) with every
    other byte a harmless 1; bytes_at maps 0x4B-shape payload offsets to byte
    values (shifted for the tier)."""
    buf = bytearray([1]) * length
    struct.pack_into('<I', buf, 0, 123000)
    buf[4] = 5
    for name, value in bytes_at.items():
        buf[int(name[1:]) + SHIFT[message_type]] = value
    return buf


def _decode(message_type, payload):
    return Gen2.bms_cell_telemetry(message_type, payload)


def test_failure_byte_and_current_unreadable_bit_on_every_variant():
    for message_type, length in VARIANTS:
        for raw, expected in ((0x00, False), (0x20, True), (0x40, False), (0x60, True), (0x10, False)):
            sd = _decode(message_type, _payload(message_type, length, p10=raw))['structured_data']
            assert sd['sensor_read_failures'] == raw
            assert sd['pack_current_unreadable'] is expected
        sd = _decode(message_type, _payload(message_type, length, p10=0xff))['structured_data']
        assert sd['sensor_read_failures'] is None and sd['pack_current_unreadable'] is None


def test_bms_state_is_named_by_the_datasheet():
    names = ('STARTUP', 'IDLE', 'HIBERNATE', 'STANDBY', 'UNLOCK', 'PRECHARGE',
             'PRECHARGE_COMPLETE', 'OPERATIONAL', 'FAULT', 'IDLE_TIMEOUT')
    for message_type, length in VARIANTS:
        for raw, name in enumerate(names):
            sd = _decode(message_type, _payload(message_type, length, p38=raw))['structured_data']
            assert sd['bms_state'] == raw and sd['bms_state_label'] == name
        for raw in (10, 13, 0x80):
            sd = _decode(message_type, _payload(message_type, length, p38=raw))['structured_data']
            assert sd['bms_state'] is None and sd['bms_state_label'] is None
        sd = _decode(message_type, _payload(message_type, length, p38=0xf0))['structured_data']
        assert sd['bms_state'] is None
        assert 'bms_report_mode' not in sd and 'bms_report_mode_label' not in sd


def test_bms_temperature_byte_at_payload_25():
    for message_type, length in VARIANTS:
        out = _decode(message_type, _payload(message_type, length, p25=21))
        assert out['structured_data']['temp_fuse_c'] == 21
        assert 'Tfuse:21C' in out['conditions'] and 'Tbms' not in out['conditions']
        out = _decode(message_type, _payload(message_type, length, p25=0xff))
        assert out['structured_data']['temp_fuse_c'] is None and 'Tfuse:n/aC' in out['conditions']


def test_no_separate_load_and_bus_keys():
    # bytes 28 and 29 are part of pack_io_control_flags, named by bit after the walk
    for message_type, length in VARIANTS:
        sd = _decode(message_type, _payload(message_type, length, p28=0xff, p29=1))['structured_data']
        assert 'bms_load_flag' not in sd and 'bms_bus_engaged' not in sd
        assert sd['pack_io_control_flags'] == 0x01ff0101


def test_pack_io_control_flags_named_by_the_header_firmware():
    def run(value, part, rev):
        collected = [(0, {'message_type': '0x4B', 'structured_data': {'pack_io_control_flags': value}}, 1)]
        Gen2.decode_pack_io_control_flags(collected, part, rev)
        return collected[0][1]['structured_data']['pack_io_control_flags_active']
    bike_on = run(0x01ff0033, '75-08274', 17)
    assert bike_on.startswith('Cell measurements requested, Cell measurements applied, Pack ADC')
    assert bike_on.endswith('LPBP output on, LPBP output applied')
    assert run(0x00780033, '75-08384', 4).endswith('9 V / 5 V supply on, 9 V / 5 V supply applied, '
                                                     'Low-power B+ (LPBP) on, LPBP applied')
    assert run(0x0e0403d8, '75-08156', 16) == ('Measurement supply on, Measurement supply settled, '
                                                'Second measurement stage on, Second stage settled, '
                                                'Fuse-voltage sense on, Fuse-voltage sense settled, '
                                                'Pack manager running, Second stage settled >= 2 s, '
                                                'Current sensors zero-offset calibrated, Cell monitor configured')
    assert run(0, '75-08274', 10) == 'none'
    assert run(0x80000000, '75-08274', 10) == 'bit 31'
    assert run(0x0e0403d8, '75-08156', 28) == run(0x0e0403d8, '75-08156', 16)
    early = run(0x060403d8, '75-08156', 15)
    assert early == run(0x060403d8, '75-08156', 8)
    assert early.startswith('Measurement supply on, Measurement supply settled, ')
    assert early.endswith('Pack manager running, Second stage settled >= 2 s, bit 26')
    assert run(0x0e0403d8, '75-08156', 11).endswith('Second stage settled >= 2 s, bit 26, bit 27')
    for part, rev in (('75-08156', 0), ('75-08156', 27), (None, None), ('75-08156', 'Unknown')):
        assert run(0x0e0403d8, part, rev) is None
    assert run(None, '75-08274', 10) is None


def test_cell_temperatures_at_the_variant_offsets_and_not_on_0x4b():
    offsets = Gen2.BMS_CELL_TEMPERATURE_OFFSETS
    assert set(offsets) == {(0x4c, 61), (0x4c, 63), (0x4d, 69), (0x4d, 71)}
    for (message_type, length), (cold_at, hot_at) in offsets.items():
        payload = bytearray([1]) * length
        struct.pack_into('<I', payload, 0, 123000)
        payload[cold_at], payload[hot_at] = 17, 23
        sd = _decode(message_type, payload)['structured_data']
        assert sd['min_cell_temp_c'] == 17 and sd['max_cell_temp_c'] == 23
    for length in (43, 45):
        sd = _decode(0x4b, _payload(0x4b, length))['structured_data']
        assert 'max_cell_temp_c' not in sd


def test_adj_and_est_pack_capacity_on_0x4d():
    for (message_type, length), offsets in Gen2.BMS_CAPACITY_OFFSETS.items():
        if len(offsets) != 2:
            continue  # 0x4C has adj_pack_cap_mah only (tests/test_gen3_bms_d4.py)
        a, b = offsets
        payload = bytearray([1]) * length
        struct.pack_into('<I', payload, 0, 123000)
        struct.pack_into('<I', payload, a, 140344)
        struct.pack_into('<I', payload, b, 140283)
        sd = _decode(message_type, payload)['structured_data']
        assert sd['adj_pack_cap_mah'] == 140344
        assert sd['est_pack_cap_mah'] == 140283
        payload[a:a + 4] = b'\xf0\xf0\xf0\xf0'
        payload[b:b + 4] = b'\xff\xff\xff\xff'
        sd = _decode(message_type, payload)['structured_data']
        assert sd['adj_pack_cap_mah'] is None and sd['est_pack_cap_mah'] is None
    assert {k for k, v in Gen2.BMS_CAPACITY_OFFSETS.items() if len(v) == 2} == {(0x4d, 69), (0x4d, 71)}
    sd = _decode(0x4b, _payload(0x4b, 45))['structured_data']
    assert 'adj_pack_cap_mah' not in sd
    assert txt_unit('adj_pack_cap_mah', 140344) == txt_unit('est_pack_cap_mah', 140283) == 'mAh'


def test_pack_capacity_over_the_bound_is_withheld():
    """A capacity no pack can have (over 200,000 mAh) is not a reading; a high 4th byte makes one."""
    a, b = Gen2.BMS_CAPACITY_OFFSETS[(0x4d, 69)]
    payload = bytearray([1]) * 69
    struct.pack_into('<I', payload, 0, 123000)
    struct.pack_into('<I', payload, a, 200000)
    struct.pack_into('<I', payload, b, 200001)
    sd = _decode(0x4d, payload)['structured_data']
    assert sd['adj_pack_cap_mah'] == 200000 and sd['est_pack_cap_mah'] is None
    payload[a:a + 4] = (88101).to_bytes(3, 'little') + b'\x80'      # 3 bytes read as 88.101 Ah
    sd = _decode(0x4d, payload)['structured_data']
    assert sd['adj_pack_cap_mah'] is None


def test_charge_current_limit_u16_with_sentinels_as_none():
    for (message_type, length), at in Gen2.BMS_CHARGE_LIMIT_OFFSETS.items():
        payload = bytearray([1]) * length
        struct.pack_into('<I', payload, 0, 123000)
        struct.pack_into('<H', payload, at, 150)
        assert _decode(message_type, payload)['structured_data']['max_chg_amps'] == 150
        struct.pack_into('<H', payload, at, 0xfff0)
        assert _decode(message_type, payload)['structured_data']['max_chg_amps'] is None
    assert 'max_chg_amps' not in _decode(0x4b, _payload(0x4b, 45))['structured_data']


def test_pack_voltage_unreadable_on_0x4b_and_long_0x4d_only():
    for raw, expected in ((4, True), (0, False), (0xf0, None), (0x44, None)):
        sd = _decode(0x4b, _payload(0x4b, 43, p11=raw))['structured_data']
        assert sd['pack_voltage_unreadable'] is expected
    sd = _decode(0x4b, _payload(0x4b, 43, p30=0x60))['structured_data']
    assert sd['bms_faults'] == 0x60 and 'pack_fault_flags_b' not in sd and 'pack_fault_flags_a' not in sd
    for message_type, length in ((0x4c, 61), (0x4c, 63)):
        assert 'pack_voltage_unreadable' not in _decode(message_type, _payload(message_type, length))['structured_data']


def test_conditions_gain_a_status_fragment_and_cell_voltage_fields_are_unchanged():
    out = _decode(0x4d, _payload(0x4d, 71, p38=7))
    assert 'State:OPERATIONAL' in out['conditions'] and out['conditions'].startswith('SOC:')
    assert 'voltage_low_cell_volts' in out['structured_data']
    assert 'raw_hex' in out['structured_data']


def test_status_word_is_the_four_bytes_at_payload_26_on_every_variant_and_placeholders_are_none():
    for message_type, length in VARIANTS:
        sd = _decode(message_type, _payload(message_type, length, p26=0xd8, p27=0xf3, p28=0x07, p29=0x0e))['structured_data']
        assert sd['pack_io_control_flags'] == 0x0e07f3d8
        sd = _decode(message_type, _payload(message_type, length, p26=0x33, p27=0x00, p28=0xff, p29=0x01))['structured_data']
        assert sd['pack_io_control_flags'] == 0x01ff0033
        sd = _decode(message_type, _payload(message_type, length, p26=0xf0, p27=0xf0, p28=0xff, p29=0xf0))['structured_data']
        assert sd['pack_io_control_flags'] is None
        # 0xf0 alone is a real value of the second byte (report mode 5), not a placeholder
        sd = _decode(message_type, _payload(message_type, length, p26=0x33, p27=0xf0, p28=0x78, p29=0x00))['structured_data']
        assert sd['pack_io_control_flags'] == 0x0078f033


def test_0x4b_at_43_bytes_has_no_unknown_byte_left():
    assert all(kind != 'unknown' for _, _, kind, _ in Gen2.payload_layout(0x4b, 43))


def test_current_unreadable_rule_reads_only_the_exact_byte():
    # unloaded cell 0: with the failure byte exactly 0x20 the unloaded cell,
    # SOC and current are not readings; with 0x60 (bit 5 and another bit)
    # the rule does not apply, as before
    for message_type, length in VARIANTS:
        sd = _decode(message_type, _payload(message_type, length, p10=0x20, p16=0, p17=0))['structured_data']
        assert sd['pack_current_unreadable'] is True
        assert sd['voltage_unloaded_cell_volts'] is None and sd['state_of_charge_percent'] is None
        sd = _decode(message_type, _payload(message_type, length, p10=0x60, p16=0, p17=0))['structured_data']
        assert sd['pack_current_unreadable'] is True
        assert sd['voltage_unloaded_cell_volts'] == 0 and sd['state_of_charge_percent'] == 1


def test_bms_state_names_match_the_state_text():
    assert Gen2.GEN3_BMS_STATES == set(Gen2.BMS_STATE_NAMES)


def test_state_text_and_record_use_the_same_keys():
    # The text event "Entering ZERO_BMS_STATE_X" carries the name under bms_state_label, as the
    # records do; bms_state is only ever the number. Invented payload values.
    message_type, length = VARIANTS[0]
    for raw, name in enumerate(Gen2.BMS_STATE_NAMES):
        text = ('Entering ZERO_BMS_STATE_' + name).encode('latin1')
        event = Gen2.gen3_text_event(bytearray(struct.pack('<I', 250000) + bytes([0, 1]) + text + b'\x00'))
        record = _decode(message_type, _payload(message_type, length, p38=raw))['structured_data']
        assert event['bms_state_label'] == record['bms_state_label'] == name
        assert 'bms_state' not in event and record['bms_state'] == raw
