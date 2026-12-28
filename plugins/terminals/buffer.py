"""Reads one terminal's circular text buffer out of memory."""

from dataclasses import dataclass

from volatility3.framework import exceptions

from .text import mark_missing, only_text, split_ring, used

SIZE = 4096  # N_TTY_BUF_SIZE, the same in every kernel this supports
PAGE = 4096


@dataclass
class Buffer:
    raw: bytes  # exactly as it lies in memory
    leftover: bytes  # from before the terminal was last reset, or erased since
    recent: bytes  # written since then, in order
    missing: int  # bytes that are not in the image, read as zeros
    leftover_cut: bool = False  # whether the first line may have lost its beginning
    recent_cut: bool = False
    cleared: bool = True  # whether the kernel cleared this memory when the terminal was opened
    leftover_absent: bytes = b""  # a one for each byte of `leftover` that is not in the image
    recent_absent: bytes = b""

    @property
    def leftover_text(self) -> bytes:
        """The leftover bytes, with the missing ones marked.

        If the memory had another use before, what is plainly not text is left out.
        """
        kept = self._believable if self.cleared else self._believable.replace(b"\0", b"\n")
        return mark_missing(kept, self.leftover_absent)

    @property
    def recent_text(self) -> bytes:
        """The recent bytes, with the missing ones marked."""
        return mark_missing(self.recent, self.recent_absent)

    @property
    def text(self) -> bytes:
        """Everything that was found, without zeros."""
        return (self._believable + self.recent).replace(b"\0", b"")

    @property
    def size(self) -> int:
        """How many bytes of text were found."""
        return len(self.text)

    @property
    def _believable(self) -> bytes:
        """The leftover bytes, with zeros in place of what is plainly not text."""
        return self.leftover if self.cleared else only_text(self.leftover)


def read_buffer(layer, address, head, tail, cleared=True, known=SIZE):
    """Reads the buffer. `head` and `tail` count the bytes written to it and read from it.

    If the counters are damaged, the order of the text is unknown, so all of it is given as leftover.
    `known` is how many bytes of the buffer can be found. The rest are missing.
    """
    damaged = not 0 <= head - tail <= SIZE
    if damaged:
        head = 0
    raw, absent, position, end = b"", b"", address, address + min(known, SIZE)
    while position < end:
        size = min(PAGE - position % PAGE, end - position)
        try:
            raw += layer.read(position, size)
            absent += b"\0" * size
        except exceptions.InvalidAddressException:
            raw += bytes(size)
            absent += b"\1" * size
        position += size
    raw = raw.ljust(SIZE, b"\0")
    absent = absent.ljust(SIZE, b"\1")
    (leftover, recent), (leftover_absent, recent_absent) = split_ring(raw, head), split_ring(absent, head)
    leftover, leftover_absent = used(leftover, leftover_absent)
    return Buffer(
        raw,
        leftover,
        recent,
        missing=absent.count(1),
        leftover_cut=damaged or bool(0 < head < SIZE and raw[head]),
        recent_cut=head > SIZE,
        cleared=cleared,
        leftover_absent=leftover_absent,
        recent_absent=recent_absent,
    )
