"""TXT units for the Batt Dischg Cur Limited fields."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from zero_log_parser import txt_unit


def test_units():
    assert txt_unit('max_current_amps', 120) == 'A'
    assert txt_unit('max_pack_temp_celsius', 50) == '°C'
    assert txt_unit('limit_percentage', 62.5) == '%'
    assert txt_unit('is_current_limited', True) == ''
