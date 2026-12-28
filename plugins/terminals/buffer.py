"""Reads one terminal's circular text buffer out of kernel memory."""

from dataclasses import dataclass

from volatility3.framework import exceptions

from .text import only_text, split_ring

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

    @property
    def leftover_text(self) -> bytes:
        """The leftover bytes, without what is plainly not text if the memory had another use before."""
        return self.leftover if self.cleared else only_text(self.leftover)

    @property
    def size(self) -> int:
        """How many bytes of text were found. Text never holds a zero byte."""
        return sum(len(part) - part.count(0) for part in (self.leftover_text, self.recent))


def read_buffer(layer, address, head, tail, cleared=True):
    """Reads the buffer. `head` and `tail` count the bytes written to it and read from it.

    If the counters are damaged, the order of the text is unknown, so all of it is given as leftover.
    """
    damaged = not 0 <= head - tail <= SIZE
    if damaged:
        head = 0
    raw, missing, position = b"", 0, address
    while position < address + SIZE:
        size = min(PAGE - position % PAGE, address + SIZE - position)
        try:
            raw += layer.read(position, size)
        except exceptions.InvalidAddressException:
            raw += bytes(size)
            missing += size
        position += size
    leftover, recent = split_ring(raw, head)
    leftover_cut = damaged or bool(0 < head < SIZE and raw[head])
    return Buffer(raw, leftover, recent, missing, leftover_cut, head > SIZE, cleared)
