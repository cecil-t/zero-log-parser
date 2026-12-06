"""Gen3 BMS 0x57 cell overvoltage fault set entry in its 7-byte form (13 with
the prefix). Invented values."""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2, LogFile


def _payload(cell_mv=4012, index=9, pack_mv=111_234, subsecond=37_000):
    return bytearray(struct.pack('<IBBhBi', subsecond, 0x41, 0x09, cell_mv, index, pack_mv))


def test_seven_byte_set_entry_decodes():
    entry = Gen2.bms_cell_voltage_fault(0x57, _payload())
    assert entry['event'] == 'BMS Cell Overvoltage Fault Set'
    sd = entry['structured_data']
    assert sd['trigger_cell_mv'] == 4012 and sd['trigger_cell_index'] == 9 and sd['pack_voltage_mv'] == 111_234
    assert sd['subsecond_us'] == 37_000 and sd['sequence'] == 0x41
    assert entry['conditions'] == 'Cell 9: 4012 mV, Pack: 111.234 V'


def test_unavailable_cell_index_and_other_lengths():
    assert Gen2.bms_cell_voltage_fault(0x57, _payload(index=0xff))['structured_data']['trigger_cell_index'] is None
    assert Gen2.bms_cell_voltage_fault(0x57, _payload() + b'\x00').get('structured_data') is None
    assert Gen2.bms_cell_voltage_fault(0x57, _payload(subsecond=2_000_000)).get('structured_data') is None


def test_registered_for_gen3_bms_files_only():
    assert 0x57 in Gen2._entry_parsers(LogFile.log_type_bms, gen3_text=True)
    assert 0x57 not in Gen2._entry_parsers(LogFile.log_type_mbb, gen3_text=True)
    assert 0x57 not in Gen2._entry_parsers(LogFile.log_type_bms, gen3_text=False)
    assert 0x58 not in Gen2._entry_parsers(LogFile.log_type_bms, gen3_text=True)
