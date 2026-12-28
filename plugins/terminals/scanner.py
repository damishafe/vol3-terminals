"""Finds text that closed terminals left in memory.

When a terminal closes, the kernel releases its two buffers but does not wipe them. The text stays until
the memory is used for something else. Nothing points to it any more, so all of memory is searched for
pages that start the way a terminal buffer does.
"""

from __future__ import annotations  # Volatility still supports Python 3.8

import logging
import struct
import unicodedata
from dataclasses import dataclass
from collections.abc import Iterator
from typing import Optional

from volatility3.framework import exceptions, interfaces

from .buffer import PAGE, Buffer, read_buffer

vollog = logging.getLogger(__name__)

# The counters of a terminal buffer. All of them only grow, and are set to zero by a reset.
COUNTERS = ("read_head", "commit_head", "canon_head", "echo_head", "echo_commit", "echo_mark")
LARGEST_COUNT = 1 << 40  # a terminal would need years to reach this

# The keys that a terminal treats specially, as a set of bits with one for each character. Interrupt, quit
# and suspend are special at every prompt. A character that can be seen never is.
ALWAYS_SPECIAL = 1 << 0x03 | 1 << 0x1A | 1 << 0x1C
CAN_BE_SPECIAL = (1 << 0x20) - 1 | 1 << 0x7F | 1 << 0xFF


@dataclass
class Unlinked:
    """A buffer that belongs to no open terminal."""

    address: int  # where it is in physical memory
    source: str
    opened: int  # when, on the kernel's own clock. Only good for putting these in order
    buffer: Buffer


class BufferScanner(interfaces.layers.ScannerInterface):
    """Finds the pages of memory that start with the counters and settings of a terminal buffer."""

    thread_safe = True
    _version = (1, 0, 0)
    _required_framework_version = (2, 0, 0)

    def __init__(self, record: interfaces.objects.Template) -> None:
        super().__init__()
        self._counters = [record.relative_child_offset(name) for name in COUNTERS]
        self._special = record.relative_child_offset("char_map")

    def __call__(self, data: bytes, data_offset: int) -> Iterator[tuple[int, str]]:
        # The kernel gives each buffer pages of its own, so it always starts at the start of one.
        end = min(len(data) - PAGE + 1, self.chunk_size)
        for page in range(-data_offset % PAGE, end, PAGE):
            if struct.unpack_from("<Q", data, page + self._counters[0])[0] > LARGEST_COUNT:
                continue  # most pages end here, which keeps the search fast
            counters = [struct.unpack_from("<Q", data, page + offset)[0] for offset in self._counters]
            special = data[page + self._special : page + self._special + 32]
            source = classify(counters, int.from_bytes(special, "little"))
            if source:
                yield data_offset + page, source


def classify(counters, special: int) -> Optional[str]:
    """Says which end of a terminal these values would belong to, or returns None if they cannot be real."""
    written, committed, line_end, *echo = counters
    if max(counters) > LARGEST_COUNT or committed > written or line_end > written:
        return None
    if special:
        possible = special & ALWAYS_SPECIAL == ALWAYS_SPECIAL and not special & ~CAN_BE_SPECIAL
        return "typed" if possible else None
    # The end that shows the text passes everything on as it is, so it has no special keys, lines or echo.
    return "screen" if written and written == committed and not line_end and not any(echo) else None


def is_text(data: bytes) -> bool:
    """Whether at least nine tenths of the characters could have been typed or shown."""
    text = data.replace(b"\0", b"").decode("utf-8", errors="replace")
    wrong = sum(
        character == "\ufffd"
        or "\x80" <= character <= "\x9f"
        or unicodedata.category(character) in ("Cn", "Co")
        for character in text
    )
    return bool(text) and wrong * 10 <= len(text)


def find_unlinked(
    context: interfaces.context.ContextInterface,
    kernel: interfaces.context.ModuleInterface,
    in_use: set[int],
    cleared: bool,
    progress_callback=None,
) -> list[Unlinked]:
    """Searches all of memory for buffers, leaving out those at the physical addresses in `in_use`.

    A buffer takes two pages, which can be far apart. Only the first can be recognised. It holds all but
    the last few bytes of the text, and those are counted as missing.
    """
    memory = context.layers[context.layers[kernel.layer_name].dependencies[0]]
    record = kernel.get_type("n_tty_data")
    # Unless it is told otherwise, Volatility leaves out the last byte of memory, and so the last page.
    whole = [(memory.minimum_address, memory.maximum_address - memory.minimum_address + 1)]
    found = []
    for address, source in memory.scan(context, BufferScanner(record), progress_callback, whole):
        if address in in_use:
            continue
        try:
            data = context.object(record, memory.name, address)
            if source == "screen" and not (data.raw and data.real_raw and not data.num_overrun):
                continue
            start, opened = data.read_buf.vol.offset, int(data.overrun_time)
            counters = int(data.read_head), int(data.read_tail)
        except exceptions.InvalidAddressException:
            continue
        buffer = read_buffer(memory, start, *counters, cleared, known=address + PAGE - start)
        if is_text(buffer.text):
            found.append(Unlinked(address, source, opened, buffer))
        elif buffer.text:
            vollog.info(f"Ignored {source} data at {address:#x}, because it does not look like text")
    return sorted(found, key=lambda item: item.opened)
