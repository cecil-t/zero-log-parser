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
    for key in ('marker', 'temp_flags', 'mods_raw', 'amp_hours', 'pack_io_control_flags',
                'value_b', 'a', 'c', 'resistance_mohms', 'resistance_kohms', 'resistance_kiloohms',
                'subsecond_us', 'cell_voltage_min', 'microamp_hours'):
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


def test_seconds_minutes_watts_rpm_hz_ohms_microamp_hours():
    cases = {
        'hibernate_seconds': 's', 'exceeded_seconds': 's', 'fault_sets_in_seconds': 's',
        'schedule_window_a_start_min': 'min', 'schedule_window_b_duration_min': 'min',
        'discharge_power_limit_watts': 'W', 'motor_rpm': 'rpm', 'frequency_hz': 'Hz',
        'resistance_ohms': '\u03a9',
        'old_capacity_microamp_hours': '\u00b5Ah', 'capacity_change_microamp_hours': '\u00b5Ah',
    }
    for key, unit in cases.items():
        assert txt_unit(key, 7) == unit, key


def test_reserved_slots_have_no_unit():
    for key in ('zero_a', 'zero_b', 'zero_c', 'zero_d', 'reserved_zero_a', 'reserved_zero_c', 'reserved_zero_d'):
        assert txt_unit(key, 1234) == '', key
    # only the whole key: a reading that ends in _a or _c keeps its unit
    assert txt_unit('max_cell_temp_c', 25) == '°C'
    assert txt_unit('pack_zero_a', 5) == 'A'


def test_numbered_percentages_and_percentage():
    for key in ('soc_percent_1', 'soc_percent_2', 'soc_percent_3', 'cell_percent_12', 'limit_percentage', 'duty_percentage'):
        assert txt_unit(key, 55) == '%', key
    assert txt_unit('percent_count', 3) == ''


def test_milliwatt_hours_and_microohms():
    assert txt_unit('est_pack_cap_mwh', 11_000_000) == 'mWh'
    assert txt_unit('meas_disch_mwh', 0) == 'mWh'
    assert txt_unit('measured_cell_impedance_uohm', 850) == 'µΩ'
