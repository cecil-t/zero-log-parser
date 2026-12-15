"""Header text that is not a value reads 'Unknown': an initial date that is
not a firmware build date, a model that is not a model code, and a BMS or
pack serial holding the firmware's not-set value UNINITIALIZED (or its
start, in a narrower field). Invented values only."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import LogData


def test_build_date_text():
    assert LogData.is_build_date_text('Jun 12 2019 16:44:38')
    assert LogData.is_build_date_text('Jun  1 2019 16:44:38')
    for bad in (',', '>', 'd', 'ike Shut Off After I', '0,100,0', '\x02', '', None,
                'Ju 14 2017 09:45:15', 'Aap 20 2017 02:p1:14', 'Feb 30 2017 01:02:03'):
        assert not LogData.is_build_date_text(bad), bad


def test_model_code():
    for ok in ('SR', 'FXS11', 'S_A1', 'DS_AUS', 'NONE', 'SRF'):
        assert LogData.is_model_code(ok)
    for bad in ('', '\x01', ' Mo', 'G: ', '3, ', ']', '\x02M\x0f', 'ing', 'aIN', 'Cul', None):
        assert not LogData.is_model_code(bad), bad


def test_unset_serial_and_its_prefixes():
    for v in ('UNINITIALIZED', 'UNINITIA', 'UNINIT', 'UNINITIA\x00\x00'):
        assert LogData.is_unset_serial(v), v
    for v in ('UNINI', 'UNINITX', '14xx0001', '', None, 'uninitia', 'TESTSERIAL01'):
        assert not LogData.is_unset_serial(v), v
