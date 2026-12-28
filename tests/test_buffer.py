"""Fast tests that need no memory image. Run with: pytest"""

import sys
from pathlib import Path

import pytest
from volatility3.framework import exceptions

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "plugins"))

from terminals.buffer import read_buffer  # noqa: E402

PAGE = 4096
START = 0xFFFF_C900_0000_0000 + 94  # the text starts 94 bytes into the kernel's structure


class FakeLayer:
    """Memory in which only some pages are present."""

    def __init__(self, text, absent=()):
        self.memory = bytes(94) + text.ljust(PAGE, b"\0") + bytes(PAGE)
        self.absent = absent

    def read(self, address, size, pad=False):
        offset = address - (START - 94)
        for page in self.absent:
            if offset < (page + 1) * PAGE and page * PAGE < offset + size:
                raise exceptions.InvalidAddressException("fake", address, "absent")
        return self.memory[offset : offset + size]


def test_reads_recent_text():
    found = read_buffer(FakeLayer(b"id\n"), START, head=3, tail=3)
    assert (found.recent, found.leftover, found.missing) == (b"id\n", b"", 0)


def test_keeps_the_exact_bytes_for_saving_to_a_file():
    found = read_buffer(FakeLayer(b"id\nold text"), START, head=3, tail=3)
    assert found.raw == b"id\nold text".ljust(PAGE, b"\0")
    assert found.leftover == b"old text"


def test_absent_page_is_counted_and_the_rest_is_still_read():
    found = read_buffer(FakeLayer(b"id\n", absent=[1]), START, head=3, tail=3)
    assert (found.recent, found.missing) == (b"id\n", 94)


def test_missing_end_is_marked_only_if_the_text_ran_on_into_it():
    full = b"x" * PAGE
    long = read_buffer(FakeLayer(full, absent=[1]), START, head=PAGE, tail=PAGE)
    assert long.recent_text.endswith(b"xxx\n<94 bytes missing>\n")
    assert long.size == PAGE - 94
    old = read_buffer(FakeLayer(full, absent=[1]), START, head=3, tail=3)
    assert old.recent_text == b"xxx"
    assert old.leftover_text.endswith(b"xxx\n<94 bytes missing>\n")
    short = read_buffer(FakeLayer(b"id\nold", absent=[1]), START, head=3, tail=3)
    assert (short.recent_text, short.leftover_text, short.missing) == (b"id\n", b"old", 94)


def test_only_the_known_part_of_a_closed_terminals_buffer_is_read():
    found = read_buffer(FakeLayer(b"x" * PAGE), START, head=PAGE + 10, tail=PAGE + 10, known=PAGE - 94)
    assert found.missing == 94
    # The text starts at byte 10, runs into the part that is missing, and ends with the newest ten bytes.
    assert found.recent_text == b"x" * (PAGE - 94 - 10) + b"\n<94 bytes missing>\n" + b"x" * 10


def test_buffer_that_is_not_in_the_image_is_all_missing():
    found = read_buffer(FakeLayer(b"id\n", absent=[0, 1]), START, head=3, tail=3)
    assert (found.recent.strip(b"\0"), found.missing) == (b"", PAGE)


@pytest.mark.parametrize("head, tail", [(3, 4), (PAGE * 3, 0)])
def test_text_with_damaged_counters_is_kept_as_leftover(head, tail):
    found = read_buffer(FakeLayer(b"id\n"), START, head, tail)
    assert (found.leftover, found.recent) == (b"id\n", b"")


def test_text_that_may_have_lost_its_beginning_is_known():
    def cut(text, head):
        found = read_buffer(FakeLayer(text), START, head, head)
        return found.leftover_cut, found.recent_cut

    assert cut(b"id\n", 3) == (False, False)
    assert cut(b"id\nf old\n", 3) == (True, False)
    assert cut(b"x" * PAGE, PAGE) == (False, False)
    assert cut(b"x" * PAGE, PAGE + 1) == (False, True)


def test_size_counts_only_text_that_was_found():
    found = read_buffer(FakeLayer(b"id\n", absent=[0, 1]), START, head=PAGE, tail=PAGE)
    assert (found.size, found.missing) == (0, PAGE)
    assert read_buffer(FakeLayer(b"id\nold"), START, head=3, tail=3).size == 6


# From a real Linux 4.15 machine: a kernel pointer, small numbers, and characters that are text by chance.
JUNK = b"\x18\x97P\xc2\xff\xff\x00\x00\x01\x00\x00\x003\x00\x00\x00e~~\xff\xca\x80B\x01\x00\x00+\x00he\x00"


def test_unrelated_memory_is_told_apart_from_text_if_the_kernel_did_not_clear_the_buffer():
    layer = FakeLayer(b"id\n" + JUNK + b"wget http://203.0.113.9/x\rid\r" + JUNK)
    found = read_buffer(layer, START, head=3, tail=3, cleared=False)
    # The last byte is already unrelated, but it could have been the key Ctrl-X.
    text = b"wget http://203.0.113.9/x\rid\r\x18"
    assert found.leftover_text.strip(b"\n") == text
    assert found.leftover.startswith(JUNK)
    assert found.size == len(b"id\n") + len(text)


def test_everything_is_kept_if_the_kernel_did_clear_the_buffer():
    found = read_buffer(FakeLayer(b"id\n" + JUNK), START, head=3, tail=3)
    assert found.leftover_text == found.leftover == JUNK.rstrip(b"\0")
