"""Gen3 BMS 0x4E soc_snapshot (95 bytes): the datasheet's fields, the BMS-only
registration, the erased-tail rule, the marker repairs and the repeated-page
rule. Invented values only."""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2, LogFile


def _payload():
    p = bytearray(95)
    struct.pack_into('<IBB', p, 0, 421_000, 17, 0xf9)
    struct.pack_into('<hhihhhb', p, 6, 0, 0, 512, 0, 3801, 3803, 22)
    p[21:29] = bytes([61, 62, 60, 60, 100, 100, 62, 62])
    struct.pack_into('<IIIIIIIIIIiiIIhhhi', p, 29, 120_000, 119_500, 12_400_000, 12_350_000, 0, 41_000,
                     0, 4_300_000, 120_000, 12_400_000, 3610, 0, 0, 0, 2, 0, -3, -16_000)
    return p


def test_fields_take_the_datasheet_names_and_offsets():
    e = Gen2.bms_soc_snapshot(_payload())
    sd = e['structured_data']
    assert e['event'] == 'BMS SOC Snapshot'
    assert (sd['subsecond_us'], sd['sequence'], sd['marker']) == (421_000, 17, 0xf9)
    assert sd['total_pack_dis_current_ma'] == 512
    assert (sd['lowest_unloaded_cell_mv'], sd['lowest_cell_oc_mv'], sd['mean_pack_temp_c']) == (3801, 3803, 22)
    assert (sd['soc_ocv_raw_pct'], sd['soc_ocv_filt_pct'], sd['soc_est_vs_adj_mah_pct']) == (61, 62, 62)
    assert (sd['adj_pack_cap_mah'], sd['est_pack_cap_mah']) == (120_000, 119_500)
    assert (sd['adj_pack_cap_mwh'], sd['est_pack_cap_mwh']) == (12_400_000, 12_350_000)
    assert (sd['est_disch_mah'], sd['est_disch_mwh']) == (41_000, 4_300_000)
    assert (sd['ideal_pack_cap_mah'], sd['ideal_pack_cap_mwh']) == (120_000, 12_400_000)
    assert sd['reserved_zero_a'] == 3610 and sd['estimated_cell_sag_mv'] == 2
    assert sd['zero_b'] == -3 and sd['reserved_zero_d'] == -16_000
    assert 'raw_hex' not in sd and 'corrupted_fields' not in sd


def test_other_lengths_and_a_bad_prefix_stay_raw():
    for n in (67, 94, 96):
        assert Gen2.bms_soc_snapshot(bytearray(_payload()[:n] if n < 95 else _payload() + b'\x00')).get('structured_data') is None
    p = _payload()
    p[0:4] = b'\x00\xf0\xff\x00'
    assert Gen2.bms_soc_snapshot(p).get('structured_data') is None


def test_an_erased_tail_is_withheld():
    p = _payload()
    p[95 - 11:] = b'\xff' * 11
    sd = Gen2.bms_soc_snapshot(p)['structured_data']
    assert sd['measured_cell_impedance_uohm'] is None and sd['reserved_zero_d'] is None
    assert sd['estimated_cell_sag_mv'] is None and sd['measured_cell_sag_mv'] is None and sd['zero_b'] is None
    assert sd['reserved_zero_c'] == 0
    assert set(sd['corrupted_fields']) == {'measured_cell_impedance_uohm', 'estimated_cell_sag_mv',
                                           'measured_cell_sag_mv', 'zero_b', 'reserved_zero_d'}
    p = _payload()
    p[95 - 2:] = b'\xff\xff'
    assert 'corrupted_fields' not in Gen2.bms_soc_snapshot(p)['structured_data']


def test_registered_for_gen3_bms_logs_only():
    assert Gen2._entry_parsers(LogFile.log_type_bms, gen3_text=True)[0x4e] == Gen2.bms_soc_snapshot
    assert Gen2._entry_parsers(LogFile.log_type_mbb, gen3_text=True)[0x4e] == Gen2.gen3_firmware_build_info
    assert Gen2._entry_parsers(LogFile.log_type_bms)[0x4e] == Gen2.gen3_firmware_build_info


def test_a_marker_over_the_prefix_is_repaired():
    p = _payload()
    p[0:4] = Gen2.PAGE_MARKER
    e = Gen2._repair_marker_prefix(0x4e, bytes(p), [(0, 4, True)], Gen2.bms_soc_snapshot)
    sd = e['structured_data']
    assert sd['subsecond_us'] is None and sd['adj_pack_cap_mah'] == 120_000
    assert sd['corrupted_fields'] == ['subsecond_us']


def test_fields_after_a_repeated_page_are_withheld():
    size = Gen2.PAGE_SIZE
    page = bytes(range(size))
    buf = bytearray(page * 3)
    start = size - 40           # the boundary falls at payload offset 33, and page 1 repeats page 0
    p = _payload()
    body = bytes(p)
    end = start + 7 + len(body)
    sd = Gen2.bms_soc_snapshot(p)['structured_data']
    assert Gen2._withhold_repeated_page_fields(sd, Gen2.bms_soc_snapshot, body, buf, start, end)
    assert sd['subsecond_us'] == 421_000 and sd['total_pack_dis_current_ma'] == 512
    assert sd['adj_pack_cap_mah'] == 120_000
    assert sd['est_pack_cap_mah'] is None and sd['reserved_zero_d'] is None
    buf[size:2 * size] = bytes(size)    # the page after the boundary is its own
    sd = Gen2.bms_soc_snapshot(p)['structured_data']
    assert not Gen2._withhold_repeated_page_fields(sd, Gen2.bms_soc_snapshot, body, buf, start, end)
