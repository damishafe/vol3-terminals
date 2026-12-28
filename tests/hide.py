"""Hides processes from the process list of a copied memory image, the way a rootkit would.

usage: hide.py <image> <symbols directory> <user ID> <output> [vol command]

It unlinks processes on that user's terminal from the kernel's process list, so linux.pslist no longer
shows them: first only the login shell, then only the program started from it, then all of them with the
sshd that serves them. Each time the plugin must name exactly what was hidden, and still report the same
owner and text. Exits with an error if it does not.
"""

import re
import shutil
import struct
import sys
from concurrent.futures import ThreadPoolExecutor

from validate import run_plugin

PLUGINS = ["linux.pslist.PsList", "linux.terminals.List", "linux.terminals.Text"]


def file_position(image, address):
    """Turns a physical address into a position in an ELF memory image."""
    with open(image, "rb") as file:
        header = file.read(64)
        (start,), (size, count) = struct.unpack_from("<Q", header, 32), struct.unpack_from("<HH", header, 54)
        for index in range(count):
            file.seek(start + index * size)
            kind, _, offset, _, physical, length = struct.unpack("<IIQQQQ", file.read(40))
            if kind == 1 and physical <= address < physical + length:
                return address - physical + offset
    raise SystemExit(f"physical address {address:#x} is not in the image")


def processes(cell):
    """Reads a cell such as 'bash (178), python3 (247)' as {178: 'bash', 247: 'python3'}."""
    return {int(pid): name for name, pid in re.findall(r"(?:^|, )(.*?) \((\d+)\)", cell)}


def write(image, changes):
    """Writes each value at its position, and returns what was there before."""
    before = []
    with open(image, "r+b") as file:
        for position, value in changes:
            file.seek(position)
            before.append((position, file.read(8)))
            file.seek(position)
            file.write(value)
    return before


def main(image, symbols, user, output, vol="vol"):
    def run_all(target):
        with ThreadPoolExecutor() as pool:
            return list(pool.map(lambda plugin: run_plugin(vol, target, symbols, plugin), PLUGINS))

    def text(rows, login):
        same = [row for row in rows if (row["Terminal"], row["PID"]) == (login["Terminal"], login["PID"])]
        return [(row["Source"], row["Age"], row["Text"]) for row in same]

    _, terminals, before = run_all(image)
    problems = [f"{row['Terminal']} reports hidden processes" for row in terminals if row["Hidden"] != "-"]
    login = next(
        (row for row in terminals if str(row["UID"]) == user and len(processes(row["Attached"])) > 1), None
    )
    if not login:
        raise SystemExit(f"user {user} has no terminal with a program running in {image}")
    attached, servers = processes(login["Attached"]), processes(login["Opened by"])
    program = {pid: name for pid, name in attached.items() if pid != login["PID"]}
    cases = {
        "only the login shell": {login["PID"]: login["Process"]},
        "only the program it started": program,
        "the whole login and its sshd": {**attached, **servers},
    }
    shutil.copyfile(image, output)
    for title, hidden in cases.items():
        rows = run_plugin(vol, image, symbols, "linux.unlink.Unlink", "--pid", *map(str, hidden))
        changes = [(file_position(image, row["Address"]), struct.pack("<Q", row["Value"])) for row in rows]
        original = write(output, changes)
        listed, now, after = run_all(output)
        write(output, reversed(original))

        wrong = [f"PID {row['PID']} is still in linux.pslist" for row in listed if row["PID"] in hidden]
        same = [
            row for row in now if (row["Terminal"], row["Devpts"]) == (login["Terminal"], login["Devpts"])
        ]
        found = same[0] if same else dict.fromkeys(login, "-")
        for column in ("PID", "Process", "UID", "Attached"):
            if found[column] != login[column]:
                wrong.append(f"{column} was {login[column]!r}, and is now {found[column]!r}")
        expected = {pid: name for pid, name in hidden.items() if pid in attached}
        if processes(found["Hidden"]) != expected:
            wrong.append(f"hidden processes are {expected}, but {found['Hidden']!r} is reported")
        if text(before, login) != text(after, login):
            wrong.append("the recovered text changed")
        print(f"{'FAIL' if wrong else 'PASS'}  hid {title}: {login['Terminal']} reports {found['Hidden']}")
        problems += wrong
    print("\n".join(problems) or f"\n{len(cases)} ways of hiding a login checked, 0 problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
