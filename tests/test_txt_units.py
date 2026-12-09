"""TXT units come from the whole last part of a key name, never from letters inside a word. Invented values."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from zero_log_parser import txt_unit


def test_max_inside_a_word_is_not_milliamps():
    assert txt_unit('max_cell_temp_c', 25) == '°C'
    assert txt_unit('max_chg_amps', 128) == 'A'
    assert txt_unit('max_disch_amps', 592) == 'A'
    assert txt_unit('system_max_voltage_volts', 116.4) == 'V'
    assert txt_unit('voltage_max_volts', 4.057) == 'V'
    assert txt_unit('max_charge_current_a', 12.5) == 'A'
    assert txt_unit('max_charge_voltage_mv', 116400) == 'mV'


def test_endings():
    cases = {
        'min_cell_temp_c': '°C', 'temp_fuse_c': '°C', 'pack_temp_celsius': '°C',
        'charge_current_a': 'A', 'cmd_in_a': 'A', 'battery_current_amps': 'A',
        'current_ma': 'mA', 'discharge_current_ma': 'mA',
        'charging_target_mv': 'mV', 'pack_voltage_millivolts': 'mV', 'old_value_millivolts': 'mV',
        'pack_voltage_volts': 'V', 'ac_volts_v': 'V',
        'soc_meas_disch_pct': '%', 'charge_target_pct': '%', 'state_of_charge_percent': '%',
        'adj_pack_cap_mah': 'mAh', 'nominal_capacity_mah': 'mAh',
        'speed_kmh': 'km/h', 'odometer_km': 'km',
    }
    for key, unit in cases.items():
        assert txt_unit(key, 7) == unit, key


def test_no_unit_without_a_unit_ending():
    for key in ('marker', 'temp_flags', 'mods_raw', 'motor_rpm', 'amp_hours', 'pack_io_control_flags',
                'schedule_window_a_start_min', 'value_b', 'a', 'c'):
        assert txt_unit(key, 7) == '', key


def test_keys_whose_ending_does_not_give_the_unit():
    assert txt_unit('voltage_max', 4057) == 'mV'
    assert txt_unit('voltage_min_1', 4049) == txt_unit('voltage_min_2', 4049) == 'mV'
    assert txt_unit('soc_percent_1', 98) == '%'
    assert txt_unit('voltage_ac', 237) == 'V'
    assert txt_unit('value_a', 3) == ''
    assert txt_unit('balance_or_current', 2) == ''


def test_a_flag_has_no_unit():
    assert txt_unit('pack_current_unreadable', True) == ''
    assert txt_unit('pack_voltage_unreadable', False) == ''
