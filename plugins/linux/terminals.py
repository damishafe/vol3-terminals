"""Recovers what was typed into, and shown on, the terminals of a Linux machine."""

from __future__ import annotations  # Volatility still supports Python 3.8

import logging
from collections.abc import Iterator

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility

from volatility3.plugins.linux import pslist
from volatility3.plugins.terminals.buffer import Buffer
from volatility3.plugins.terminals.finder import Terminal, TerminalFinder
from volatility3.plugins.terminals.scanner import BufferScanner, Unlinked
from volatility3.plugins.terminals.text import printable, screen_lines, typed_lines

vollog = logging.getLogger(__name__)


class TerminalPlugin:
    """Shared behaviour. Subclasses define `columns` and `rows`."""

    _required_framework_version = (2, 13, 0)
    _version = (1, 0, 0)
    columns = []

    @classmethod
    def options(cls):
        return []

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Linux kernel", architectures=["Intel64"]
            ),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
            requirements.ListRequirement(
                name="pid",
                element_type=int,
                optional=True,
                description="Only show the terminals these process IDs use",
            ),
            requirements.VersionRequirement(
                name="buffer_scanner", component=BufferScanner, version=(1, 0, 0)
            ),
            requirements.BooleanRequirement(
                name="scan",
                default=False,
                optional=True,
                description="Also search all of memory for text that closed terminals left",
            ),
            *cls.options(),
        ]

    def buffers(self, finder: TerminalFinder, terminal: Terminal) -> Iterator[tuple[str, Buffer]]:
        """Yields the buffers of a terminal: what was typed, then what was shown."""
        ends = {"typed": lambda: terminal.tty, "screen": lambda: terminal.tty.link}
        for source, end in ends.items():
            try:
                tty = end()
                if not tty:
                    continue  # only SSH-style terminals have a second end
                buffer = finder.read(tty)
            except (exceptions.InvalidAddressException, ValueError) as error:
                vollog.warning(f"{terminal.name}: the {source} text cannot be read: {error}")
                continue
            if buffer.missing:
                vollog.warning(
                    f"{terminal.name}: {buffer.missing} bytes of {source} text are not in the image"
                )
            yield source, buffer

    def rows(self, finder: TerminalFinder, terminal: Terminal) -> Iterator[tuple]:
        raise NotImplementedError

    def unlinked_rows(self, name: str, found: Unlinked) -> Iterator[tuple]:
        raise NotImplementedError

    def _generator(self):
        finder = TerminalFinder(self.context, self.config["kernel"])
        wanted = set(self.config.get("pid") or [])
        terminals = finder.find()
        for pid in sorted(wanted.difference(*(terminal.pids for terminal in terminals))):
            vollog.warning(f"PID {pid} does not use any open terminal")
        for terminal in terminals:
            if not wanted or wanted & terminal.pids:
                for row in self.rows(finder, terminal):
                    yield 0, row
        if not self.config["scan"]:
            return
        if wanted:
            vollog.warning("--scan was skipped, because text from closed terminals belongs to no process")
            return
        unlinked = finder.find_unlinked(self._progress_callback)
        if unlinked and finder.incomplete:
            vollog.warning(
                "Some open terminals could not be read, so text listed as unlinked may be from one of them"
            )
        for number, found in enumerate(unlinked, 1):
            for row in self.unlinked_rows(f"unlinked/{number}", found):
                yield 0, row

    def run(self):
        return renderers.TreeGrid(self.columns, self._generator())


def window_width(tty) -> int:
    """The number of columns in the terminal's window, or 0 if it is not known."""
    try:
        return int(tty.winsize.ws_col)
    except exceptions.InvalidAddressException:
        return 0


def describe(tasks, just_started=lambda task: False) -> str:
    return (
        ", ".join(
            f"{process_name(task)} ({pid}{', just started' if just_started(task) else ''})"
            for pid, task in tasks.items()
        )
        or "-"
    )


def process_name(task) -> str:
    return printable(utility.array_to_string(task.comm))


def owner(terminal: Terminal) -> tuple:
    """The PID, name and user ID of the process that started the session."""
    leader = terminal.leader
    if not leader:
        return NO_OWNER
    user = (
        int(leader.cred.uid) if leader.cred and leader.cred.is_readable() else renderers.NotAvailableValue()
    )
    return int(leader.pid), process_name(leader), user


NO_OWNER = (renderers.NotAvailableValue(),) * 3


class List(TerminalPlugin, interfaces.plugins.PluginInterface):
    """Lists terminals, who uses them, and how much text each one still holds."""

    columns = [
        ("Terminal", str), ("Devpts", str), ("PID", int), ("Process", str), ("UID", int), ("Attached", str),
        ("Hidden", str), ("Opened by", str), ("Seen in", str), ("Typed", int), ("Screen", int), ("Missing", int),
        ("File output", str),
    ]  # fmt: skip

    @classmethod
    def options(cls):
        return [
            requirements.BooleanRequirement(
                name="dump",
                default=False,
                optional=True,
                description="Save each buffer exactly as it is in memory",
            )
        ]

    def rows(self, finder, terminal):
        sizes, missing, files = {"typed": 0, "screen": 0}, 0, []
        for source, buffer in self.buffers(finder, terminal):
            sizes[source] = buffer.size
            missing += buffer.missing
            pid = int(terminal.leader.pid) if terminal.leader else "unknown"
            files += self.save(f"{terminal.name}.pid-{pid}.{source}", buffer)
        yield (
            terminal.name, finder.filesystem(terminal.tty) if terminal.name.startswith("pts/") else "-",
            *owner(terminal), describe(terminal.attached), describe(terminal.hidden, finder.just_started), describe(terminal.opened_by),
            ", ".join(sorted(terminal.seen_in)), sizes["typed"], sizes["screen"], missing,
            ", ".join(files) or "-",
        )  # fmt: skip

    def unlinked_rows(self, name, found):
        sizes = [found.buffer.size if found.source == source else 0 for source in ("typed", "screen")]
        files = self.save(f"{name}.{found.address:#x}.{found.source}", found.buffer)
        yield (
            name, "-", *NO_OWNER, "-", "-", "-", f"memory at {found.address:#x}", *sizes, found.buffer.missing,
            ", ".join(files) or "-",
        )  # fmt: skip

    def save(self, name: str, buffer: Buffer) -> list[str]:
        """Saves a buffer that holds anything, if that was asked for. Returns the names of the files."""
        if not self.config["dump"] or not buffer.raw.strip(b"\0"):
            return []
        with self.open(f"{name.replace('/', '-')}.bin") as output:
            output.write(buffer.raw)
        return [output.preferred_filename]


class Text(TerminalPlugin, interfaces.plugins.PluginInterface):
    """Shows what was typed into each terminal, and what was on its screen."""

    columns = [
        ("Terminal", str), ("PID", int), ("Process", str), ("UID", int), ("Source", str), ("Age", str),
        ("Text", str),
    ]  # fmt: skip

    @classmethod
    def options(cls):
        return [
            requirements.BooleanRequirement(
                name="raw",
                default=False,
                optional=True,
                description="Show the exact bytes instead of readable lines",
            )
        ]

    def rows(self, finder, terminal):
        width = window_width(terminal.tty)
        for source, buffer in self.buffers(finder, terminal):
            for age, line in self.lines(source, buffer, width):
                yield terminal.name, *owner(terminal), source, age, line

    def unlinked_rows(self, name, found):
        for age, line in self.lines(found.source, found.buffer, width=0):
            yield name, *NO_OWNER, found.source, age, line

    def lines(self, source: str, buffer: Buffer, width: int) -> Iterator[tuple[str, str]]:
        """Yields the age and text of each line in a buffer, or of its exact bytes."""
        leftover = "leftover" if buffer.cleared else "uncertain"
        if self.config["raw"]:
            for age, data in ((leftover, buffer.leftover), ("recent", buffer.recent)):
                if data:
                    yield age, ascii(data.decode("latin-1"))[1:-1]
            return
        for age, data, cut in (
            (leftover, buffer.leftover_text, buffer.leftover_cut),
            ("recent", buffer.recent_text, buffer.recent_cut),
        ):
            for line in typed_lines(data, cut) if source == "typed" else screen_lines(data, width, cut):
                yield age, line
