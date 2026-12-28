"""Damages copies of a memory image and checks that the plugins cope and say what they left out.

usage: damage.py <image> <symbols directory> <output> [vol command]

Everything is damaged in one copy, which is written to <output>. Exits with an error if a check fails.
"""

import json
import shutil
import struct
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from hide import file_position
from validate import Report, run_plugin

NOWHERE = 0xFFFF_8000_DEAD_0000  # an address that no page table leads to
PAGE = 4096


def main(image, symbols, output, vol="vol"):
    truth = [json.loads(line) for line in Path(f"{image}.truth").read_text().splitlines()]
    report, fields, owners = Report(vol, image, symbols), {}, {}
    for row in run_plugin(vol, image, symbols, "linux.fields.Fields"):
        fields.setdefault((row["Terminal"], row["Devpts"]), {})[row["Field"]] = row["Address"]

    def find(scenario):
        """The name and filesystem of the terminal that a session used.

        The name alone is not enough, because a container's terminals are numbered from 0 again.
        """
        terminal = report.terminal(next(session for session in truth if session["scenario"] == scenario))
        place = terminal["Terminal"], terminal["Devpts"]
        owners[place] = terminal["PID"]
        return place

    unreadable = find("bash, history cleared")
    no_screen = find("Python prompt")
    nonsense = find("SSH to the next machine")
    lost = find("output longer than the buffer")
    hostile = find("command stopped with Ctrl-C")
    changes = [
        (fields[unreadable]["typed buffer"], "<Q", NOWHERE),
        (fields[no_screen]["link"], "<Q", NOWHERE),
        (fields[nonsense]["typed read_head"], "<Q", 2**64 - 1),
        (fields[nonsense]["window"], "<HH", 65535, 65535),
        # Neither end of this one can be recognised as part of a terminal now. Only a search finds its text.
        (fields[lost]["driver"], "<Q", NOWHERE),
        (fields[lost]["screen driver"], "<Q", NOWHERE),
        (fields[hostile]["leader comm"], "16s", b"\x1b[31mX\r\n\x1b]0;x\x07"),
        (fields["ttyS0", "-"]["driver lines"], "<I", 0x7FFF_FFFF),
    ]
    shutil.copyfile(image, output)
    with open(output, "r+b") as file:
        for address, form, *values in changes:
            file.seek(file_position(image, address))
            file.write(struct.pack(form, *values))

    with ThreadPoolExecutor() as pool:
        runs = [
            pool.submit(run_plugin, vol, output, symbols, plugin, "--scan", warnings=True)
            for plugin in ("linux.terminals.List", "linux.terminals.Text")
        ]
        (terminals, _), (text, warnings) = (run.result() for run in runs)
    problems = 0

    def check(passed, title):
        nonlocal problems
        problems += not passed
        print("PASS " if passed else "FAIL ", title)

    def rows(terminal, source):
        place = terminal[0], owners.get(terminal), source
        return [row for row in text if (row["Terminal"], row["PID"], row["Source"]) == place]

    def shown(terminal, source):
        return [row["Text"] for row in rows(terminal, source)]

    check(f"{unreadable[0]}: the typed text cannot be read" in warnings, "an unreadable buffer is reported")
    check(not shown(unreadable, "typed") and shown(unreadable, "screen"), "the terminal's other end is shown")
    check(f"{no_screen[0]}: the screen text cannot be read" in warnings, "an unreadable link is reported")
    check("target = '203.0.113.9'" in shown(no_screen, "typed"), "what was typed there is shown")
    ages = {row["Age"] for row in rows(nonsense, "typed")}
    # Before Linux 4.18, text that is not recent is called `uncertain`.
    check(ages in ({"leftover"}, {"uncertain"}), "text with an impossible position is not called recent")
    check(
        any("sudo tail -2 /etc/shadow" in line for line in shown(nonsense, "typed")), "and it is still shown"
    )
    check(any("carol@web2" in line for line in shown(nonsense, "screen")), "an impossible width does no harm")
    check(
        lost not in {(row["Terminal"], row["Devpts"]) for row in terminals},
        "a terminal without a driver is not listed",
    )
    unlinked = {(row["Terminal"], None) for row in text if row["Terminal"].startswith("unlinked/")}
    check(
        any("seq 1 3000" in shown(name, "typed") for name in unlinked), "a search finds what was typed there"
    )
    check(any("echo finished" in "".join(shown(name, "screen")) for name in unlinked), "and its screen")
    check("may be from one of them" in warnings, "it is not claimed that the terminal was closed")
    everything = json.dumps(terminals, ensure_ascii=False) + json.dumps(text, ensure_ascii=False)
    check(
        everything.isprintable() and "<U+001B>[31mX" in everything,
        "a hostile process name cannot act on the screen",
    )
    print(f"\n{len(changes)} kinds of damage, {problems} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
