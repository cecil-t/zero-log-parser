"""Damaged rows of the classic battery and MBB types and of Gen3 BMS cell
telemetry: a value no real row of the type reaches (a voltage over 135 V, a
cell over 5 V, SOC over 110, a current over 1,000 A, and the other bounds in
Gen2.ROW_DAMAGE_LIMITS) marks a record whose bytes are not its own, and every
value of it is withheld (null, listed in corrupted_fields). Fields that name
the event, and constants of the row type, stay. Invented values only."""
import logging
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2

P = Gen2._entry_parsers()
MARK = b'\x00\xf0\xff\x00'
LOGGER = logging.getLogger('test_damaged_rows')


def _withheld(sd, keep=()):
    values = {k: v for k, v in sd.items() if k not in ('corrupted_fields',) + tuple(keep)}
    return all(v is None for v in values.values()) and set(sd['corrupted_fields']) <= set(values)


def test_contactor_state():
    real = struct.pack('<BIIi', 0, 103_400, 103_300, -1_250)
    sd = P[0x15](real)['structured_data']
    assert 'corrupted_fields' not in sd and sd['pack_voltage_volts'] == 103.4
    entry = P[0x15](struct.pack('<BIIi', 0, 103_400, 1_090_622_267, 1_699_881_038))
    sd = entry['structured_data']
    assert entry['event'] == 'Contactor was Opened' and sd['contactor_state'] == 'opened'
    assert _withheld(sd, keep=('contactor_state',))
    assert 'pack_voltage_volts' in sd['corrupted_fields'] and 'discharge_current_amps' in sd['corrupted_fields']
    # a current alone past the bound
    sd = P[0x15](struct.pack('<BIIi', 1, 115_200, 114_800, 16_775_966))['structured_data']
    assert _withheld(sd, keep=('contactor_state',))


def test_contactor_drive():
    sd = P[0x18](struct.pack('<BIIBxxx', 1, 104_200, 104_100, 36))['structured_data']
    assert 'corrupted_fields' not in sd and sd['duty_cycle_percent'] == 36
    sd = P[0x18](struct.pack('<BIIBxxx', 1, 104_200, 3_762_372, 178))['structured_data']
    assert _withheld(sd) and 'duty_cycle_percent' in sd['corrupted_fields']


def test_current_limited():
    sd = P[0x39](struct.pack('<HHbH', 120, 3_300, 31, 690))['structured_data']
    assert 'corrupted_fields' not in sd and sd['limit_current_amps'] == 120
    sd = P[0x39](struct.pack('<HHbH', 45_570, 11_304, 120, 60_153))['structured_data']
    assert _withheld(sd, keep=('is_current_limited',)) and sd['is_current_limited'] is True
    # the maximum current alone past the bound: only it and what derives from it
    sd = P[0x39](struct.pack('<HHbH', 565, 3_540, 10, 45_594))['structured_data']
    assert sd['corrupted_fields'] == ['current_reduction_amps', 'limit_percentage', 'max_current_amps']
    assert sd['max_current_amps'] is None and sd['limit_current_amps'] == 565 and sd['max_pack_temp_celsius'] == 10


def test_low_chassis_isolation():
    sd = P[0x3a](struct.pack('<IB', 98, 5))['structured_data']
    assert 'corrupted_fields' not in sd and sd['affected_cell_number'] == 5
    sd = P[0x3a](struct.pack('<IB', 1_881_156_656, 114))['structured_data']
    assert _withheld(sd, keep=('isolation_fault',)) and sd['isolation_fault'] is True


def _status(soc=84, pack_mv=108_500, mot=45, ctl=35, rpm=2_400, batt=60, motor=80, amb=21, odo=10_500, ph=30, pl=28):
    p = bytearray(27)
    struct.pack_into('<bbHIhhH', p, 0, ph, pl, soc, pack_mv, mot, ctl, rpm)
    struct.pack_into('<hB', p, 0x10, batt, 0x03)
    struct.pack_into('<hhI', p, 0x13, motor, amb, odo)
    return p


def test_riding_and_disarmed():
    for t, keep in ((0x2c, ()), (0x3c, ('vehicle_state',))):
        sd = P[t](_status())['structured_data']
        assert 'corrupted_fields' not in sd and sd['state_of_charge_percent'] == 84
        for bad in (dict(soc=12_849), dict(pack_mv=542_584_880), dict(batt=26_723), dict(rpm=20_230),
                    dict(amb=-19_968), dict(ctl=19_474), dict(ph=110)):
            sd = P[t](_status(**bad))['structured_data']
            assert _withheld(sd, keep=keep), (t, bad)
        # an odometer past any bike's is not part of the test
        sd = P[t](_status(odo=3_832_605_997))['structured_data']
        assert 'corrupted_fields' not in sd and sd['odometer_km'] == 3_832_605_997


def test_charging():
    p = bytearray(15)
    struct.pack_into('<bbHIb', p, 0, 25, 24, 71, 109_400, -3)
    sd = P[0x2d](p)['structured_data']
    assert 'corrupted_fields' not in sd and sd['pack_voltage_volts'] == 109.4
    struct.pack_into('<bbHI', p, 0, 25, 24, 11_542, 1_291_948_862)
    sd = P[0x2d](p)['structured_data']
    assert _withheld(sd, keep=('bms_charge_enabled',)) and sd['bms_charge_enabled'] is False


def _battery_status(event, vmod, smax, smin, vcap, cur):
    return bytearray(struct.pack('<BBIIIIh', event, 1, vmod, smax, smin, vcap, cur)) + bytearray(3)


def test_battery_status():
    entry = P[0x33](_battery_status(1, 111_200, 111_300, 111_100, 104_000, -2))
    assert 'corrupted_fields' not in entry['structured_data']
    entry = P[0x33](_battery_status(0, 1_867_317_248, 0, 0, 0, 26_723))
    sd = entry['structured_data']
    assert entry['event'] == 'Module 01 Opening Contactor'
    assert _withheld(sd, keep=('module_number', 'event_type', 'event_code'))
    assert 'module_voltage_volts' in sd['corrupted_fields']
    # a capacitor reading above the pack, as real opening rows show, stays
    sd = P[0x33](_battery_status(0, 112_676, 0, 0, 141_375, -15))['structured_data']
    assert 'corrupted_fields' not in sd and sd['capacitor_voltage_volts'] == 141.375
    sd = P[0x33](_battery_status(0, 114_503, 0, 0, 1_296_207_070, 12))['structured_data']
    assert _withheld(sd, keep=('module_number', 'event_type', 'event_code'))
    # the -100 mV no-capacitor value is no reading, not damage
    sd = P[0x33](_battery_status(1, 111_200, 111_300, 111_100, 0xffffff9c, 0))['structured_data']
    assert 'corrupted_fields' not in sd and sd['capacitor_voltage_volts'] is None


def _telemetry(low=3_800, unloaded=3_790, high=3_900, soc=60, current_ma=-12_500, pack_mv=108_000):
    """A 43-byte 0x4B payload, base offset 14, awake."""
    payload = bytearray(43)
    struct.pack_into('<I', payload, 0, 500_000)
    payload[4], payload[5] = 10, 7
    struct.pack_into('<HHHBi', payload, 14, low, unloaded, high, soc, current_ma)
    payload[39:42] = pack_mv.to_bytes(3, 'little')
    payload[42] = 0xab
    return payload


def _collected(*payloads):
    return [(0, dict(Gen2.bms_cell_telemetry(0x4b, p), message_type='0x4B'), n) for n, p in enumerate(payloads)]


def test_cell_telemetry():
    collected = _collected(_telemetry(), _telemetry(low=69, unloaded=12_978, high=60_491, soc=12,
                                                    current_ma=500_720_458, pack_mv=5_640_020),
                           _telemetry(current_ma=5_849_668), _telemetry(low=3_900, high=3_800))
    assert Gen2.withhold_damaged_cell_telemetry(collected) == 3
    real = collected[0][1]['structured_data']
    assert 'corrupted_fields' not in real and real['state_of_charge_percent'] == 60
    for _ts, entry, _n in collected[1:]:
        sd = entry['structured_data']
        assert _withheld(sd, keep=Gen2.CELL_TELEMETRY_KEEP)
        assert sd['subsecond_us'] == 500_000 and sd['raw_hex']


def _entry(payload, timestamp=1_700_000_000, message_type=0x4b):
    body = bytes([message_type]) + struct.pack('<I', timestamp) + bytes(payload)
    return bytearray([0xb2, len(body) + 2]) + bytearray(body)


def test_cell_telemetry_value_under_the_marker_is_not_damage():
    # The page marker over the pack reads as a pack far over 135 V; it is
    # withheld as marker damage, and the rest of the row stays.
    payload = _telemetry()
    payload[39:43] = MARK
    collected = Gen2.collect_paged_bms_entries(bytes(_entry(payload)), LOGGER)
    assert Gen2.withhold_damaged_cell_telemetry(collected) == 0
    sd = collected[0][1]['structured_data']
    assert sd['corrupted_fields'] == ['pack_voltage_volts'] and sd['state_of_charge_percent'] == 60
