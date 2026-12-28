"""Fast tests that need no memory image. Run with: pytest"""

import itertools
from pathlib import Path
from types import SimpleNamespace

import pytest
import volatility3.plugins
import volatility3.plugins.linux
from volatility3.framework import exceptions
from volatility3.framework.objects import utility

PLUGINS = Path(__file__).resolve().parent.parent / "plugins"
volatility3.plugins.__path__.append(str(PLUGINS))
volatility3.plugins.linux.__path__.append(str(PLUGINS / "linux"))

from volatility3.plugins.linux.terminals import TerminalPlugin, Text, describe, window_width  # noqa: E402
from volatility3.plugins.terminals.buffer import Buffer  # noqa: E402
from volatility3.plugins.terminals.finder import (  # noqa: E402
    Terminal,
    TerminalFinder,
    is_master,
    start_time,
    terminal_name,
    until_repeated,
)

TYPED = Buffer(raw=b"id\n", leftover=b"", recent=b"id\n", missing=0)


class DamagedTty:
    """A terminal whose record is only partly in the image."""

    @property
    def link(self):
        raise exceptions.InvalidAddressException("fake", 0, "absent")


def test_unreadable_far_end_does_not_lose_the_typed_text():
    finder = SimpleNamespace(read=lambda tty: TYPED)
    found = list(TerminalPlugin().buffers(finder, Terminal("pts/0", DamagedTty())))
    assert found == [("typed", TYPED)]


def test_terminal_is_selected_by_any_process_that_uses_it():
    task = SimpleNamespace(pid=10)
    terminal = Terminal("pts/0", None, attached={11: None}, opened_by={12: None}, leader=task)
    assert terminal.pids == {10, 11, 12}


def test_hidden_login_has_only_a_leader():
    assert Terminal("pts/0", None, leader=SimpleNamespace(pid=10)).pids == {10}


class FakeKernel:
    """Holds the directory entries of terminals from two /dev/pts filesystems."""

    entries = {0x10: 24, 0x20: 52}

    def object(self, kind, offset, absolute):
        assert kind == "dentry"
        if offset not in self.entries:
            raise exceptions.InvalidAddressException("fake", offset, "absent")
        return SimpleNamespace(d_sb=SimpleNamespace(major=0, minor=self.entries[offset]))


def test_terminals_with_the_same_name_in_different_containers_are_told_apart():
    finder = TerminalFinder.__new__(TerminalFinder)
    finder.kernel = FakeKernel()
    found = [finder.filesystem(SimpleNamespace(driver_data=entry)) for entry in (0x10, 0x20, 0x30, 0)]
    assert found == ["0:24", "0:52", "-", "-"]


def test_unreadable_window_width_is_unknown():
    class Absent:
        @property
        def winsize(self):
            raise exceptions.InvalidAddressException("fake", 0, "absent")

    assert window_width(SimpleNamespace(winsize=SimpleNamespace(ws_col=132))) == 132
    assert window_width(Absent()) == 0


@pytest.fixture
def plain_strings(monkeypatch):
    """Lets fake kernel objects hold ordinary Python strings."""
    monkeypatch.setattr(utility, "array_to_string", lambda text: text)
    monkeypatch.setattr(utility, "pointer_to_string", lambda text, count: text)


@pytest.mark.parametrize("number", [3, 4])  # Linux 6.15 changed this number from 4 to 3
def test_both_ends_are_told_apart_in_every_kernel_version(plain_strings, number):
    def end(driver_name, name):
        driver = SimpleNamespace(driver_name=driver_name, name=name, type=number, subtype=1)
        return SimpleNamespace(driver=driver, index=7, name=f"{name}7")

    assert [is_master(end("pty_master", "ptm")), is_master(end("pty_slave", "pts"))] == [True, False]
    assert terminal_name(end("pty_slave", "pts")) == "pts/7"
    assert terminal_name(end("pty_slave", "ttyp")) == "ttyp7"
    assert terminal_name(end("serial", "ttyS")) == "ttyS7"


def test_a_list_that_loops_ends():
    entries = [SimpleNamespace(vol=SimpleNamespace(offset=offset)) for offset in (1, 2, 3)]
    assert list(until_repeated(itertools.cycle(entries))) == entries


def test_process_names_cannot_act_on_the_investigators_terminal(plain_strings):
    tasks = {178: SimpleNamespace(comm="\x1b[8mbash\r")}
    assert describe(tasks) == "<U+001B>[8mbash<U+000D> (178)"


class FakeTypes:
    """The sizes and positions that matter, in kernels from before and after Linux 4.19."""

    def __init__(self, member, size, numbers):
        array = SimpleNamespace(vol=SimpleNamespace(subtype=SimpleNamespace(size=size)))
        self.task = SimpleNamespace(vol=SimpleNamespace(members={member: (1000, array)}))
        self.numbers = numbers

    def get_type(self, name):
        assert name == "task_struct"
        return self.task

    def get_enumeration(self, name):
        assert name == "pid_type"
        return SimpleNamespace(choices=self.numbers)


@pytest.mark.parametrize(
    "kernel, session",
    [
        (FakeTypes("pid_links", 16, {"PIDTYPE_PID": 0, "PIDTYPE_SID": 3}), (3, 1048)),
        (FakeTypes("pids", 24, {"PIDTYPE_PID": 0, "PIDTYPE_SID": 2}), (2, 1048)),
        (FakeTypes("something_new", 24, {"PIDTYPE_PID": 0, "PIDTYPE_SID": 2}), None),
    ],
)
def test_process_links_are_found_in_every_kernel_version(kernel, session):
    finder = TerminalFinder.__new__(TerminalFinder)
    finder.kernel = kernel
    assert finder.link_position("PIDTYPE_PID") == (session and (0, 1000))
    assert finder.link_position("PIDTYPE_SID") == session


def test_hidden_process_that_may_have_started_during_the_capture_is_marked(plain_strings):
    def task(name, start_time):
        return SimpleNamespace(comm=name, start_time=start_time)

    finder = TerminalFinder.__new__(TerminalFinder)
    finder.newest = 500
    terminal = Terminal("pts/0", None, hidden={178: task("bash", 400), 860: task("sleep", 501)})
    assert describe(terminal.hidden, finder.just_started) == "bash (178), sleep (860, just started)"


def test_start_times_are_compared_in_older_kernels():
    old = SimpleNamespace(start_time=SimpleNamespace(tv_sec=2, tv_nsec=5))
    assert start_time(old) == 2_000_000_005
    assert start_time(SimpleNamespace(start_time=7)) == 7


@pytest.mark.parametrize(
    "release, cleared",
    [(b"4.15.0-20-generic", False), (b"3.10.0-1160.el7.x86_64", False), (b"4.18.0", True), (b"6.8.0-31-generic", True), (b"", False)],
)  # fmt: skip
def test_kernels_that_clear_a_new_terminals_memory_are_known(monkeypatch, release, cleared):
    finder = TerminalFinder.__new__(TerminalFinder)
    names = SimpleNamespace(name=SimpleNamespace(release=release))
    finder.kernel = SimpleNamespace(object_from_symbol={"init_uts_ns": names}.get)
    monkeypatch.setattr(utility, "array_to_string", lambda array: array.decode())
    assert finder.clears_buffers() == cleared


def test_kernel_with_an_unreadable_version_is_not_trusted_to_clear_memory():
    def absent(name):
        raise exceptions.InvalidAddressException("fake", 0, "absent")

    finder = TerminalFinder.__new__(TerminalFinder)
    finder.kernel = SimpleNamespace(object_from_symbol=absent)
    assert not finder.clears_buffers()


@pytest.mark.parametrize("cleared, age", [(True, "leftover"), (False, "uncertain")])
def test_leftover_text_is_uncertain_if_the_kernel_did_not_clear_the_buffer(cleared, age):
    buffer = Buffer(b"", leftover=b"\x01\x00wget x\r", recent=b"id\r", missing=0, cleared=cleared)
    finder = SimpleNamespace(read=lambda tty: buffer)
    tty = SimpleNamespace(link=None, winsize=SimpleNamespace(ws_col=80))

    def rows(raw):
        plugin = Text.__new__(Text)
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(Text, "config", {"raw": raw})
            return [row[-2:] for row in plugin.rows(finder, Terminal("pts/0", tty))]

    before = [(age, "^A"), (age, "<zero bytes: 1>")] if cleared else []
    assert rows(raw=False) == [*before, (age, "wget x"), ("recent", "id")]
    assert rows(raw=True) == [(age, r"\x01\x00wget x\r"), ("recent", r"id\r")]
