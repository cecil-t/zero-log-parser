"""Early Gen3 BMS logs that store each 128-byte page many times over: a 0xb2
and length byte in the last two bytes of a page that the next page repeats
are not an entry (Gen2.page_end_splices). Invented bytes only."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from zero_log_parser import Gen2


def _pages(last_two, next_is_copy):
    page1 = bytearray(b'\x11' * 128)
    page1[126:128] = last_two
    page2 = bytes(page1) if next_is_copy else b'\x22' * 128
    return bytes(128) + bytes(page1) + page2 + b'\x33' * 128


def test_header_at_page_end_before_a_copy_is_a_splice():
    buf = _pages(b'\xb2\x1f', True)
    assert Gen2.page_end_splices(buf, [(128 + 126, 0x1f)]) == {0}


def test_header_at_page_end_before_a_different_page_is_kept():
    buf = _pages(b'\xb2\x1f', False)
    assert Gen2.page_end_splices(buf, [(128 + 126, 0x1f)]) == set()


def test_header_elsewhere_in_the_page_is_kept():
    buf = _pages(b'\x11\x11', True)
    assert Gen2.page_end_splices(buf, [(128 + 100, 0x1f), (128 + 127, 0x1f), None]) == set()


def test_last_page_has_no_copy_to_check():
    buf = bytes(128) + b'\x11' * 126 + b'\xb2\x1f'
    assert Gen2.page_end_splices(buf, [(128 + 126, 0x1f)]) == set()
