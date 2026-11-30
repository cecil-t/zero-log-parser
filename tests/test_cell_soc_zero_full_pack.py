"""Gen3 BMS cell telemetry: SOC 0 on a pack of 100 V or more is no reading,
whatever the unloaded cell reads, so the SOC is null, and so is a current
of 0; another current and the cells stay. Invented values only."""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2


def _sd(low=3_953, unloaded=3_954, high=3_958, soc=0, current_ma=0, pack_mv=110_850):
    payload = bytearray(43)
    struct.pack_into('<I', payload, 0, 500_000)
    payload[4], payload[5] = 10, 7
    struct.pack_into('<HHHBi', payload, 14, low, unloaded, high, soc, current_ma)
    payload[39:42] = pack_mv.to_bytes(3, 'little')
    return Gen2.bms_cell_telemetry(0x4b, payload)['structured_data']


def test_real_unloaded_cell_soc_zero_full_pack():
    sd = _sd()
    assert sd['state_of_charge_percent'] is None and sd['battery_current_amps'] is None
    assert sd['voltage_unloaded_cell_volts'] == 3.954 and sd['pack_voltage_volts'] == 110.85


def test_low_cell_zero_soc_zero_full_pack():
    sd = _sd(low=0, unloaded=0, high=3_668, pack_mv=102_645)
    assert sd['state_of_charge_percent'] is None and sd['battery_current_amps'] is None
    assert sd['voltage_low_cell_volts'] == 0.0


def test_non_zero_current_kept():
    sd = _sd(current_ma=-2_797)
    assert sd['state_of_charge_percent'] is None and sd['battery_current_amps'] == -2.797


def test_genuine_zero_and_lower_packs_kept():
    assert _sd(pack_mv=86_100, low=3_050, unloaded=3_040, high=3_070)['state_of_charge_percent'] == 0
    assert _sd(pack_mv=99_162, low=3_530, unloaded=3_520, high=3_547)['state_of_charge_percent'] == 0
    assert _sd(soc=17, pack_mv=110_850)['state_of_charge_percent'] == 17
