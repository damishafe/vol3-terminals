"""Fast tests that need no memory image. Run with: pytest"""

import struct
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "plugins"))

from terminals.scanner import COUNTERS, BufferScanner, classify, is_text  # noqa: E402

PAGE = 4096
SPECIAL = 1 << 3 | 1 << 4 | 1 << 0x1A | 1 << 0x1C | 1 << 0x7F  # what a shell's terminal has


@pytest.mark.parametrize(
    "counters, special, source",
    [
        ((9, 9, 9, 9, 9, 9), SPECIAL, "typed"),
        ((0, 0, 0, 0, 0, 0), SPECIAL, "typed"),  # just reset, so all of its text is leftover
        ((9, 5, 5, 0, 0, 0), SPECIAL, "typed"),  # part of a line was typed
        ((9, 9, 0, 0, 0, 0), 0, "screen"),
        ((0, 0, 0, 0, 0, 0), 0, None),  # an empty page
        ((9, 5, 0, 0, 0, 0), 0, None),
        ((9, 9, 3, 0, 0, 0), 0, None),
        ((9, 9, 0, 7, 0, 0), 0, None),
        ((5, 9, 0, 0, 0, 0), SPECIAL, None),  # more was read than written
        ((5, 5, 9, 0, 0, 0), SPECIAL, None),
        ((1 << 41, 5, 5, 0, 0, 0), SPECIAL, None),
        ((9, 9, 9, 0, 0, 1 << 41), SPECIAL, None),
        ((9, 9, 9, 0, 0, 0), SPECIAL | 1 << ord("a"), None),  # a letter is never special
        ((9, 9, 9, 0, 0, 0), 1 << 3, None),  # quit and suspend always are
    ],
)
def test_only_possible_settings_are_taken_for_a_terminal(counters, special, source):
    assert classify(counters, special) == source


@pytest.fixture
def scanner():
    places = {name: number * 8 for number, name in enumerate(COUNTERS)} | {"char_map": 64}
    return BufferScanner(SimpleNamespace(relative_child_offset=places.get))


def page(counters, special):
    return (struct.pack("<6Q", *counters).ljust(64, b"\0") + special.to_bytes(32, "little")).ljust(
        PAGE, b"\0"
    )


def test_buffers_are_found_at_the_start_of_pages_only(scanner):
    typed, screen = page([9] * 6, SPECIAL), page([9, 9, 0, 0, 0, 0], 0)
    memory = bytes(PAGE) + typed + b"\xff" * PAGE + screen
    assert list(scanner(memory, 0)) == [(PAGE, "typed"), (3 * PAGE, "screen")]
    # The search is done in pieces, which do not have to start or end where a page does.
    assert list(scanner(memory[100:], 100)) == [(PAGE, "typed"), (3 * PAGE, "screen")]
    assert list(scanner(memory[:-1], 0)) == [(PAGE, "typed")]


def test_a_buffer_where_two_pieces_overlap_is_found_once(scanner):
    memory = page([9] * 6, SPECIAL) * 3
    scanner.chunk_size = 2 * PAGE
    assert [offset for offset, _ in scanner(memory, 0)] == [0, PAGE]


@pytest.mark.parametrize(
    "data, expected",
    [
        (b"wget http://203.0.113.9/x\r\0\0", True),
        ("caf\u00e9 \u65e5\u672c\r".encode(), True),
        (b"\x03\x03\x04", True),  # keys that a person can press
        (b"\xf0\x9f\xff\xfe\x81\x82\x90\xc3", False),
        (bytes(8), False),
    ],
)
def test_text_is_told_apart_from_other_data(data, expected):
    assert is_text(data) == expected
