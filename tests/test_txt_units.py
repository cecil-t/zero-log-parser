"""TXT units come from the whole last part of a structured_data key name,
never from letters inside a word ("max", "temp"). Invented values only."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import txt_unit


def test_max_inside_a_word_is_not_milliamps():
    assert txt_unit('max_current_amps', 128) == 'A'
    assert txt_unit('max_pack_temp_celsius', 25) == '°C'
    assert txt_unit('system_max_voltage_volts', 116.4) == 'V'
    assert txt_unit('voltage_max_volts', 4.057) == 'V'


def test_millivolt_keys_are_not_volts():
    for key in ('pack_voltage_millivolts', 'switched_voltage_millivolts', 'low_cell_voltage_millivolts',
                'old_value_millivolts', 'new_value_millivolts', 'adjustment_millivolts', 'min_cell_voltage_mv'):
        assert txt_unit(key, 110_000) == 'mV', key


def test_endings():
    cases = {
        'pack_temp_celsius': '°C', 'motor_temp_c': '°C', 'pack_temperature_coldest_c': '°C',
        'battery_current_amps': 'A', 'current_ma': 'mA', 'discharge_current_ma': 'mA',
        'pack_voltage_volts': 'V', 'pack_voltage_mv': 'mV',
        'state_of_charge_percent': '%', 'limit_percentage': '%',
        'speed_kmh': 'km/h', 'odometer_km': 'km', 'range_km': 'km',
        'exceeded_seconds': 's', 'discharge_power_limit_watts': 'W', 'motor_rpm': 'rpm',
        'frequency_hz': 'Hz', 'resistance_ohms': 'Ω',
        'old_capacity_microamp_hours': 'µAh', 'capacity_change_microamp_hours': 'µAh',
    }
    for key, unit in cases.items():
        assert txt_unit(key, 7) == unit, key


def test_no_unit_without_a_unit_ending():
    for key in ('marker', 'temp_flags', 'module_number', 'cell_number', 'resistance_kiloohms',
                'resistance_megaohms', 'microamp_hours', 'is_low_resistance'):
        assert txt_unit(key, 7) == '', key


def test_keys_whose_ending_does_not_give_the_unit():
    assert txt_unit('voltage_max', 4057) == 'mV'
    assert txt_unit('voltage_min_1', 4049) == txt_unit('voltage_min_2', 4049) == 'mV'
    assert txt_unit('voltage_ac', 237) == 'V'
    assert txt_unit('balance_or_current', 2) == ''
    for key in ('soc_percent_1', 'soc_percent_2', 'soc_percent_3'):
        assert txt_unit(key, 98) == '%', key


def test_a_flag_has_no_unit():
    assert txt_unit('is_current_limited', True) == ''
    assert txt_unit('is_current_limited', False) == ''
