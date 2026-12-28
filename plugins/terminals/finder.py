"""Finds the open terminals in a Linux memory image.

There is no single complete list, so four are combined: each process's controlling terminal, each
process's open files, the devpts filesystem that holds SSH-style terminals, and the kernel's terminal
drivers. The last two do not depend on the process list. Each terminal also leads to the processes in its
session, so a process that is missing from the process list still shows here.
"""

from __future__ import annotations  # Volatility still supports Python 3.8

import re
from dataclasses import dataclass, field
from typing import Optional
from collections.abc import Iterator

from volatility3.framework import constants, exceptions, interfaces
from volatility3.framework.objects import utility

from volatility3.plugins.linux import pslist

from .buffer import Buffer, read_buffer
from .scanner import Unlinked, find_unlinked

# Values from the kernel's headers.
DEVPTS_SUPER_MAGIC = 0x1CD1
N_TTY = 0

FILE_OPERATIONS = ("tty_fops", "ptmx_fops", "console_fops")
MAX_OPEN_FILES = 500_000
MAX_DRIVER_LINES = 4096


@dataclass
class Terminal:
    name: str
    tty: interfaces.objects.ObjectInterface
    seen_in: set[str] = field(default_factory=set)
    attached: dict[int, interfaces.objects.ObjectInterface] = field(default_factory=dict)
    opened_by: dict[int, interfaces.objects.ObjectInterface] = field(default_factory=dict)
    hidden: dict[int, interfaces.objects.ObjectInterface] = field(default_factory=dict)
    leader: Optional[interfaces.objects.ObjectInterface] = None  # normally the login shell

    @property
    def pids(self) -> set[int]:
        """Every process known to use this terminal."""
        return {*self.attached, *self.opened_by, *([int(self.leader.pid)] if self.leader else [])}


class TerminalFinder:
    def __init__(self, context: interfaces.context.ContextInterface, kernel_name: str):
        self.context = context
        self.kernel_name = kernel_name
        self.kernel = context.modules[kernel_name]
        self.layer = context.layers[self.kernel.layer_name]
        self.terminals: dict[int, Terminal] = {}
        self.listed: set[int] = set()  # the addresses of the processes in the process list
        self.newest = 0  # when the last of them started
        self.incomplete = False  # whether an open terminal could not be read

    def find(self) -> list[Terminal]:
        for search in (self._from_processes, self._from_devpts, self._from_drivers):
            search()
        for terminal in self.terminals.values():
            self._add_session(terminal)
            terminal.attached = dict(sorted(terminal.attached.items()))
            terminal.leader = terminal.leader or next(iter(terminal.attached.values()), None)
        return sorted(
            self.terminals.values(), key=lambda item: (item.name.rstrip("0123456789"), int(item.tty.index))
        )

    def read(self, tty: interfaces.objects.ObjectInterface) -> Buffer:
        """Reads the text buffer behind one end of a terminal.

        Raises ValueError if this end has no such buffer, and InvalidAddressException if the kernel's
        record of it is not in the image.
        """
        if not tty.ldisc or not tty.disc_data or int(tty.ldisc.ops.num) != N_TTY:
            raise ValueError("no text buffer")
        data = self.kernel.object("n_tty_data", offset=int(tty.disc_data), absolute=True)
        counters = int(data.read_head), int(data.read_tail)
        return read_buffer(self.layer, data.read_buf.vol.offset, *counters, self.clears_buffers())

    def find_unlinked(self, progress_callback=None) -> list[Unlinked]:
        """Searches memory for text that closed terminals left. Call `find` first."""
        in_use = set()
        for terminal in self.terminals.values():
            for end in (lambda: terminal.tty, lambda: terminal.tty.link):
                try:
                    if end() and end().disc_data:
                        address = int(end().disc_data) & self.layer.address_mask
                        in_use.add(self.layer.translate(address)[0])
                except exceptions.InvalidAddressException:
                    self.incomplete = True
        return find_unlinked(self.context, self.kernel, in_use, self.clears_buffers(), progress_callback)

    def clears_buffers(self) -> bool:
        """Whether this kernel clears a terminal's buffer when the terminal is opened.

        Before Linux 4.18, a new buffer still held whatever its memory was last used for.
        """
        try:
            release = utility.array_to_string(self.kernel.object_from_symbol("init_uts_ns").name.release)
        except exceptions.InvalidAddressException:
            return False
        version = re.match(r"(\d+)\.(\d+)", release)
        return bool(version) and (int(version[1]), int(version[2])) >= (4, 18)

    def just_started(self, task: interfaces.objects.ObjectInterface) -> bool:
        """Whether a process started after every listed one.

        If the memory was copied while the machine was running, such a process may only be missing from
        the process list because that part of memory was copied before the process started.
        """
        return start_time(task) > self.newest

    def filesystem(self, tty: interfaces.objects.ObjectInterface) -> str:
        """The device number of the /dev/pts that holds this terminal. Containers have their own."""
        try:
            if not tty.driver_data:
                return "-"
            superblock = self.kernel.object("dentry", offset=int(tty.driver_data), absolute=True).d_sb
            return f"{superblock.major}:{superblock.minor}"
        except exceptions.InvalidAddressException:
            return "-"

    def _add(self, tty, seen_in: str) -> Optional[Terminal]:
        """Records a terminal, given either of its ends. Returns None if it is not readable."""
        try:
            offset = int(tty.link) if is_master(tty) else int(tty.vol.offset)
            if offset not in self.terminals:
                tty = self._tty(offset)
                self.terminals[offset] = Terminal(terminal_name(tty), tty)
        except (exceptions.InvalidAddressException, ValueError):
            self.incomplete = True
            return None
        self.terminals[offset].seen_in.add(seen_in)
        return self.terminals[offset]

    def _add_session(self, terminal: Terminal) -> None:
        """Adds every process in the terminal's session, found from the terminal itself.

        A process that was removed from the kernel's process list is still a member of its session.
        """
        try:
            control = terminal.tty.ctrl if terminal.tty.has_member("ctrl") else terminal.tty
            if not control.session:
                return
            session = control.session.dereference()
            leaders = list(self._linked_tasks(session, "PIDTYPE_PID"))
            for task in leaders + list(self._linked_tasks(session, "PIDTYPE_SID")):
                terminal.attached.setdefault(int(task.pid), task)
                if task.vol.offset not in self.listed:
                    terminal.hidden[int(task.pid)] = task
            terminal.leader = leaders[0] if leaders else None
        except exceptions.InvalidAddressException:
            return

    def _linked_tasks(self, pid, kind: str) -> Iterator[interfaces.objects.ObjectInterface]:
        """The processes that share this struct pid as their PID, or as their session."""
        found = self.link_position(kind)
        if not found:
            return
        number, position = found
        nodes = until_repeated(self._nodes(pid.tasks[number].first))
        try:
            for node in nodes:
                offset = int(node.vol.offset) - position
                task = self.kernel.object("task_struct", offset=offset, absolute=True)
                if task.is_valid():
                    yield task
        except exceptions.InvalidAddressException:
            return

    @staticmethod
    def _nodes(pointer) -> Iterator[interfaces.objects.ObjectInterface]:
        while pointer:
            node = pointer.dereference()
            yield node
            pointer = node.next

    def link_position(self, kind: str) -> Optional[tuple[int, int]]:
        """The number of a kind of process link, and where a process keeps its link of that kind."""
        members = self.kernel.get_type("task_struct").vol.members
        for name in ("pid_links", "pids"):  # Linux 4.19 renamed the array and made its entries smaller
            if name in members:
                offset, array = members[name]
                number = self.kernel.get_enumeration("pid_type").choices[kind]
                return number, offset + number * array.vol.subtype.size
        return None

    def _tty(self, address: int) -> interfaces.objects.ObjectInterface:
        return self.kernel.object("tty_struct", offset=address, absolute=True)

    def _from_processes(self) -> None:
        operations = set()
        for name in FILE_OPERATIONS:
            if self.kernel.has_symbol(name):
                operations.add(self.kernel.get_absolute_symbol_address(name))
        for task in pslist.PsList.list_tasks(self.context, self.kernel_name):
            pid = int(task.pid)
            self.listed.add(task.vol.offset)
            self.newest = max(self.newest, start_time(task))
            try:
                if task.signal.tty:
                    terminal = self._add(task.signal.tty.dereference(), "process")
                    if terminal:
                        terminal.attached[pid] = task
            except exceptions.InvalidAddressException:
                pass
            for tty in self._open_terminals(task, operations):
                terminal = self._add(tty, "open file")
                if terminal and is_master(tty):
                    terminal.opened_by[pid] = task

    def _open_terminals(self, task, operations: set[int]) -> Iterator[interfaces.objects.ObjectInterface]:
        try:
            table, count = task.files.get_fds(), int(task.files.get_max_fds())
            if not table or count > MAX_OPEN_FILES:
                return
            files = utility.array_of_pointers(
                table, count=count, subtype=self._type("file"), context=self.context
            )
        except exceptions.InvalidAddressException:
            return
        for file in files:
            try:
                if file and int(file.f_op) in operations and file.private_data:
                    private = self.kernel.object(
                        "tty_file_private", offset=int(file.private_data), absolute=True
                    )
                    if private.tty:
                        yield private.tty.dereference()
            except exceptions.InvalidAddressException:
                continue

    def _from_devpts(self) -> None:
        superblocks = self.kernel.object_from_symbol("super_blocks")
        for superblock in superblocks.to_list(self._type("super_block"), "s_list"):
            try:
                if int(superblock.s_magic) != DEVPTS_SUPER_MAGIC:
                    continue
                for entry in until_repeated(superblock.s_root.dereference().get_subdirs()):
                    if entry.d_fsdata:
                        self._add(self._tty(int(entry.d_fsdata)), "devpts")
            except exceptions.InvalidAddressException:
                continue

    def _from_drivers(self) -> None:
        for driver in self.kernel.object_from_symbol("tty_drivers").to_list(
            self._type("tty_driver"), "tty_drivers"
        ):
            try:
                if not driver.ttys or not 0 < int(driver.num) <= MAX_DRIVER_LINES:
                    continue
                lines = utility.array_of_pointers(
                    driver.ttys.dereference(),
                    count=int(driver.num),
                    subtype=self._type("tty_struct"),
                    context=self.context,
                )
                for tty in lines:
                    if tty:
                        self._add(tty.dereference(), "driver")
            except exceptions.InvalidAddressException:
                continue

    def _type(self, name: str) -> str:
        return self.kernel.symbol_table_name + constants.BANG + name


def start_time(task) -> int:
    """When a process started, in nanoseconds since the machine did."""
    value = task.start_time
    if hasattr(value, "tv_sec"):  # before Linux 3.17
        return int(value.tv_sec) * 10**9 + int(value.tv_nsec)
    return int(value)


def is_master(tty) -> bool:
    """Whether this is the end that a program such as sshd holds, rather than the shell's end."""
    return _driver_text(tty.driver.driver_name) == "pty_master"


def terminal_name(tty) -> str:
    if _driver_text(tty.driver.driver_name) == "pty_slave" and _driver_text(tty.driver.name) == "pts":
        return f"pts/{int(tty.index)}"
    name = utility.array_to_string(tty.name)
    if not name.isprintable() or not name:
        raise ValueError("not a terminal")
    return name


def _driver_text(pointer) -> str:
    """Reads one of a driver's names. Its type numbers are no use here: they differ between kernels."""
    return utility.pointer_to_string(pointer, count=32)


def until_repeated(entries) -> Iterator[interfaces.objects.ObjectInterface]:
    """Stops a damaged list that leads back to itself from being followed for ever."""
    seen = set()
    for entry in entries:
        if entry.vol.offset in seen:
            return
        seen.add(entry.vol.offset)
        yield entry
