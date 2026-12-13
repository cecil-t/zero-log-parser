"""
Tests for the BMS firmware revision used by revision-keyed maps when the
FST/Gen3 BMS log header reads revision 0 (Gen2.bms_map_revision,
Gen2.fst_bms_commit): the firmware package's build number and commit hash
name the revision (FST_BMS_PACKAGE_REVS). Synthetic headers only, invented
serials.
"""

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2


def _header(part=b'75-08156', rev=0, build=462, commit=b'9bc4a646', shift=0):
    """An un-escaped FST/Gen3 BMS header entry (0xb2, length, type 0xfb ...)
    with the datasheet's fields; shift moves the fields after the device
    name one byte early (-1), as a lost byte does."""
    h = bytearray(125)
    h[0], h[1], h[2] = 0xb2, 125, 0xfb
    h[0x0d:0x10] = b'BMS'
    h[0x17:0x1f] = b'FST Mono'
    h[0x38:0x44] = b'ZZ0000TEST01'
    h[0x58:0x58 + len(part)] = part
    h[0x68:0x6a] = struct.pack('<H', rev)
    h[0x6a:0x6c] = struct.pack('<H', build)
    h[0x6c:0x6c + len(commit)] = commit
    if shift == -1:
        del h[0x10]
        h.append(0)
    return bytes(h) + b'\xb2\x07\x4b' + b'\x01' * 4


def test_revision_0_takes_the_package_revision():
    raw = _header(rev=0, build=462, commit=b'9bc4a646')
    assert Gen2.fst_bms_commit(raw) == '9bc4a646'
    assert Gen2.bms_map_revision(raw, '75-08156', 0, 462) == 20
    raw = _header(rev=0, build=841, commit=b'aae8e417c')
    assert Gen2.bms_map_revision(raw, '75-08156', 0, 841) == 26


def test_shifted_header_reads_the_commit_at_the_shift():
    raw = _header(rev=0, build=841, commit=b'aae8e417c', shift=-1)
    assert Gen2.fst_bms_commit(raw) == 'aae8e417c'
    assert Gen2.bms_map_revision(raw, '75-08156', 0, 841) == 26


def test_the_same_package_has_another_revision_on_the_bmu():
    raw = _header(part=b'75-08274', rev=0, build=841, commit=b'aae8e417c')
    assert Gen2.bms_map_revision(raw, '75-08274', 0, 841) == 15


def test_non_zero_revision_is_kept():
    raw = _header(rev=19, build=462, commit=b'9bc4a646')
    assert Gen2.bms_map_revision(raw, '75-08156', 19, 462) == 19


def test_unknown_or_damaged_package_keeps_revision_0():
    raw = _header(rev=0, build=462, commit=b'9bc4a647')            # commit not in the table
    assert Gen2.bms_map_revision(raw, '75-08156', 0, 462) == 0
    raw = _header(rev=0, build=463, commit=b'9bc4a646')            # build not in the table
    assert Gen2.bms_map_revision(raw, '75-08156', 0, 463) == 0
    raw = _header(rev=0, build=462, commit=b'9bc4a64\x01')         # not hex text
    assert Gen2.fst_bms_commit(raw) is None
    assert Gen2.bms_map_revision(raw, '75-08156', 0, 462) == 0
    assert Gen2.bms_map_revision(_header(), '75-08156', 0, 'Unknown') == 0


def test_package_revision_selects_the_pack_io_map():
    raw = _header(rev=0, build=462, commit=b'9bc4a646')
    assert Gen2.pack_io_control_bit_names('75-08156', 0) is None
    rev = Gen2.bms_map_revision(raw, '75-08156', 0, 462)
    assert Gen2.pack_io_control_bit_names('75-08156', rev) == Gen2.PACK_IO_CONTROL_BITS_MY19
