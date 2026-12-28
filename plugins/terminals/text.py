"""Turns the bytes of a kernel terminal buffer into readable lines."""

import itertools
import re
import unicodedata

TAB_WIDTH = 8
CUT = "[...]"  # stands for the lost beginning of a line
DEFAULT_WIDTH = 80  # what programs assume when the terminal does not give its width

# What a program sends to a screen. A string, such as a window title, must be complete and hold only
# ordinary characters. Otherwise the text that follows an unfinished one would be hidden.
SCREEN_ESCAPE = re.compile(
    r"\x1b(?:"
    r"\[(?P<args>[0-?]*)[ -/]*(?P<final>[@-~])"  # CSI: cursor movement and colours
    r"|\[[0-?]*[ -/]*$"  # the same, cut off by the end of the buffer
    r"|\][^\x00-\x1f\x7f]*(?:\x07|\x1b\\)"  # OSC: window titles
    r"|[PX^_][^\x00-\x1f\x7f]*\x1b\\"  # DCS and other strings
    r"|[ -/]+[0-~]"
    r"|[^\x00-\x1f\x7f]"
    r")"
)

# The keys that are given a name. Anything else that starts with Escape is shown as it was typed.
KEY = re.compile(r"\x1b(?:\[(?P<number>\d+)(?:;\d+)*~|(?:\[(?:1;\d+)?|O)(?P<letter>[A-DFHZ]))")

# What a terminal program sends by itself, in between the keys that are typed.
NOT_TYPED = re.compile(
    r"\x1b(?:"
    r"\[20[01]~"  # around pasted text
    r"|\[[IO]"  # the window was selected or left
    r"|\[<\d+;\d+;\d+[Mm]"  # the mouse
    r"|\[\d+;\d+R|\[[?>=][\d;]*(?:c|n|\$y)"  # answers about the cursor and the terminal
    r"|\]\d+;rgb:[0-9a-fA-F/]+(?:\x07|\x1b\\)"  # answers about colours
    r")"
)

# Everything between two of these is one piece of text, if it is text at all. Bytes that are not valid
# UTF-8 are decoded to the second kind.
NOT_TEXT = re.compile("([\0\udc80-\udcff]+)")
SHORTEST_TEXT = 4  # what the `strings` command uses too

KEYS = {
    "A": "<Up>",
    "B": "<Down>",
    "C": "<Right>",
    "D": "<Left>",
    "H": "<Home>",
    "F": "<End>",
    "Z": "<BackTab>",
}
NUMBERED_KEYS = {
    "1": "<Home>", "2": "<Insert>", "3": "<Delete>", "4": "<End>", "5": "<PageUp>", "6": "<PageDown>",
    "7": "<Home>", "8": "<End>",
}  # fmt: skip


def split_ring(data, head):
    """Splits a circular buffer into (leftover, recent) text.

    `head` counts the bytes written since the buffer was last reset. A reset only sets the count to
    zero, and erasing a line only lowers it, so what lies beyond the count is left over from before.
    """
    if head >= len(data):
        cut = head % len(data)
        return b"", data[cut:] + data[:cut]
    return data[head:].strip(b"\0"), data[:head]


def only_text(data):
    """Replaces everything that is plainly not text with zeros.

    Like the `strings` command, this keeps a piece if it has several readable characters in a row.
    """

    def is_text(piece):
        runs = itertools.groupby(piece, lambda character: character.isprintable() or character in "\t\r\n")
        return any(readable and len(list(run)) >= SHORTEST_TEXT for readable, run in runs)

    pieces = NOT_TEXT.split(data.decode("utf-8", errors="surrogateescape"))
    encoded = [(piece, piece.encode("utf-8", errors="surrogateescape")) for piece in pieces]
    return b"".join(raw if is_text(piece) else bytes(len(raw)) for piece, raw in encoded)


def typed_lines(data, cut=False):
    """Returns the lines typed into a terminal, with erased characters removed.

    Keys that change a line in a way that cannot be known, such as Tab, are named instead. `cut` says
    that the first line may have lost its beginning.
    """
    text = data.decode("utf-8", errors="replace")
    lines, line, position = [], [], 0
    while position < len(text):
        character = text[position]
        ignored = NOT_TYPED.match(text, position)
        key = KEY.match(text, position)
        name = _key(key) if key and not ignored else None
        position = ignored.end() if ignored else key.end() if name else position + 1
        if ignored:
            continue
        moved = any(len(item) > 1 for item in line)
        if name:
            line.append(name)
        elif character in "\r\n\0":
            lines.append(line)
            line = []
        elif character in "\x7f\x08":
            if not line or len(line[-1]) == 1:
                line = line[:-1]
            else:
                line.append("<Backspace>")
        elif character == "\x15" and not moved:
            line = []
        elif character == "\x17" and _last_word(line) is not None:
            line = line[: _last_word(line)]
        elif character == "\t":
            line.append("<Tab>")
        elif character == "\x1b":
            line.append("<Esc>")
        elif character < " ":
            line.append("^" + chr(ord(character) + 64))
        else:
            line.append(_visible(character))
    lines.append(line)
    return _readable(lines, cut)


def _key(match):
    """Names the key behind an escape sequence, or returns None if it has no name."""
    return NUMBERED_KEYS.get(match["number"]) if match["number"] else KEYS[match["letter"]]


def _last_word(line):
    """Where the last word of a line starts, or None if a key in or after it makes that unknown."""
    start = len(line)
    while start and line[start - 1] == " ":
        start -= 1
    while start and line[start - 1] != " ":
        start -= 1
        if len(line[start]) > 1:
            return None
    return start


def screen_lines(data, width=0, cut=False):
    """Returns the lines shown on a terminal, as they looked once each line was finished.

    `width` is the number of columns in the window. A line that reached the edge continues on the next
    row, and is returned as one line. Moving the cursor then only affects that last row.
    """
    width = width or DEFAULT_WIDTH
    text = data.decode("utf-8", errors="replace")
    lines, line, position = [], [], 0
    row = column = 0  # where the current row starts in the line, and the cursor's place in that row
    while position < len(text):
        character = text[position]
        escape = SCREEN_ESCAPE.match(text, position) if character == "\x1b" else None
        position = escape.end() if escape else position + 1
        if escape:
            final, count = escape["final"], min(_count(escape), width)
            cursor = row + column
            if final and final in "HfABJ":
                # The program moved to another part of the screen.
                lines.append(line)
                line, row, column = [], 0, 0
            elif final == "K" and escape["args"] == "1":
                line[row : cursor + 1] = " " * len(line[row : cursor + 1])
            elif final == "K":
                del line[row if escape["args"] == "2" else cursor :]
            elif final == "C":
                column = min(column + count, width - 1)
            elif final == "D":
                column = max(0, min(column, width - 1) - count)
            elif final == "G":
                column = count - 1
            elif final == "P":
                del line[cursor : cursor + count]
            elif final == "X":
                erased = line[cursor : cursor + count]
                line[cursor : cursor + count] = " " * len(erased)
            elif final == "@":
                line[cursor:cursor] = " " * count
                del line[row + width :]
        elif character in "\n\0":
            lines.append(line)
            line, row, column = [], 0, 0
        elif character == "\r":
            if column == DEFAULT_WIDTH + 1 and line[-1] == " ":
                # Shells continue a command on the next row by printing a space and "\r" at the edge.
                # This one took the width to be 80, so the window has been resized since.
                row += DEFAULT_WIDTH
            column = 0
        elif character == "\x08":
            column = max(0, min(column, width - 1) - 1)
        elif character == "\t":
            column = min(column + TAB_WIDTH - column % TAB_WIDTH, width - 1)
        elif character >= " " and character != "\x7f":
            cells = _cells(character)
            if not cells and line:
                line[-1] += character
                continue
            if column + len(cells) > width:
                row, column = row + max(width, column), 0
            line += " " * (row + column - len(line))
            line[row + column : row + column + len(cells)] = cells
            column += len(cells)
    lines.append(line)
    return _readable(lines, cut)


def _cells(character):
    """Returns what a character puts in each column it covers. An accent covers none of its own."""
    if unicodedata.combining(character):
        return []
    return (
        [_visible(character), ""]
        if unicodedata.east_asian_width(character) in "WF"
        else [_visible(character)]
    )


def printable(text):
    """Names every character that would be invisible, or could act on the investigator's terminal."""
    return "".join(map(_visible, text))


def _visible(character):
    return character if character.isprintable() else f"<U+{ord(character):04X}>"


def _count(escape):
    first = (escape["args"] or "").split(";")[0]
    return max(1, int(first[:9])) if first.isdecimal() else 1


def _readable(lines, cut):
    lines = ["".join(line).rstrip() for line in lines]
    if cut and lines[0]:
        lines[0] = CUT + lines[0]
    return [line for line in lines if line]
