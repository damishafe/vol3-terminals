"""Compares the plugin's output on a memory image with the text that was really typed.

usage: validate.py <image> <symbols directory> [vol command]

The image comes from demo/build.sh, which writes the ground truth next to it as <image>.truth.
Exits with an error if any check fails.
"""

import json
import mmap
import re
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

TESTS = Path(__file__).resolve().parent
PLUGINS = f"{TESTS.parent / 'plugins'};{TESTS / 'plugins'}"
FOUND_IN = {
    "both": {"typed", "screen"},
    "typed": {"typed"},
    "screen": {"screen"},
    "key": {"typed"},
    "printed": {"screen"},
    "cut": set(),
    "gone": set(),
    "wiped": set(),
    "none": set(),
}
CUT = "[...]"  # how the plugin marks a line that has lost its beginning
WIPED = re.compile(r"<zero bytes: \d+>")  # and what the kernel wiped


def run_plugin(vol, image, symbols, plugin, *options, warnings=False):
    command = [vol, "-q", "-r", "json", "-p", PLUGINS, "-s", symbols, "-f", image, plugin, *options]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode:
        raise SystemExit(result.stderr)
    rows = json.loads(result.stdout)
    return (rows, result.stderr) if warnings else rows


def check_owner(session, terminal, paused):
    """Yields every difference between who used a terminal and who is reported."""
    openers = set(re.findall(r"(?:^|, )(.*?) \(\d+\)", terminal["Opened by"]))
    reported = {"uid": terminal["UID"], "process": terminal["Process"], "opened_by": openers}
    actual = {**session, "opened_by": {session["opened_by"]}}
    for key, value in reported.items():
        if value != actual[key]:
            yield f"{key} should be {actual[key]!r}, not {value!r}"
    # A process can start while a running machine's memory is copied. The plugin must say so.
    hidden = [] if terminal["Hidden"] == "-" else re.split(r"(?<=\)), ", terminal["Hidden"])
    if any(paused or "just started" not in process for process in hidden):
        yield f"nothing was hidden, but {terminal['Hidden']!r} is reported"


def is_line(shown, line):
    """Whether a row shows this line, or the end of it if the row is marked as having lost its start."""
    return line.endswith(shown[len(CUT) :]) if shown.startswith(CUT) else shown == line


def is_wiped(text, known):
    return bool(WIPED.fullmatch(text)) and text not in known


def survived(image, session):
    """Whether the exact keys that were typed in a session are still in the image.

    This does not use Volatility. The keys lie in a row like this only in the terminal's own buffer.
    """
    keys = "".join(line["text"] + "\r" for line in session["lines"]).encode()
    with open(image, "rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as memory:
        return memory.find(keys) != -1


def check_closed(image, session, report):
    """Yields what is wrong with how a closed session is reported."""
    lines = [line["text"] for line in session["lines"] if line["text"] not in ("tty", "exit")]
    if any(line in row["Text"] for row in report.text for line in lines):
        yield "text of a closed session is reported as an open terminal's"
    if survived(image, session):
        found = (
            [row["Text"] for row in rows if row["Source"] == "typed"] for rows in report.unlinked.values()
        )
        if [line["text"] for line in session["lines"]] not in found:
            yield "its text is still in the image, but was not recovered"


def unrelated(sessions, report):
    """Yields the rows of every unlinked buffer that holds nothing that was typed or shown."""
    known = [line["text"] for session in sessions for line in session["lines"]]
    # Short ones could be part of anything, and so could a mark such as <zero bytes: 1>.
    known = [text for text in known if len(text) >= 5 and not text.startswith("<")]
    for name, rows in report.unlinked.items():
        if not any(text in row["Text"] for row in rows for text in known):
            yield name, [row for row in rows if not row["Text"].startswith("<")]


def is_uncertain(rows):
    """Whether the plugin itself says that none of this may be from a terminal."""
    return all(row["Age"] == "uncertain" for row in rows)


def not_typed(session, rows):
    """Yields every row that is shown as typed, but was not typed in this session."""
    known = [line["text"] for line in session["lines"]]
    hidden = any(line["where"] == "wiped" for line in session["lines"])
    for row in rows:
        if row["Source"] != "typed" or any(is_line(row["Text"], line) for line in known):
            continue
        if not (hidden and is_wiped(row["Text"], known)):
            yield row


def check_session(session, rows):
    """Yields a description of every difference between the session and what was recovered."""
    typed = [row["Text"] for row in rows if row["Source"] == "typed"]
    recent = [row["Text"] for row in rows if row["Source"] == "typed" and row["Age"] == "recent"]
    screen = [row["Text"] for row in rows if row["Source"] == "screen"]
    known = [line["text"] for line in session["lines"]]
    if any(line["where"] == "wiped" for line in session["lines"]):
        typed, recent = ([text for text in texts if not is_wiped(text, known)] for texts in (typed, recent))
    for line in session["lines"]:
        text, expected = line["text"], FOUND_IN[line["where"]]
        if "typed" in expected and text not in typed:
            yield f"typed text not recovered: {text!r}"
        if "screen" in expected and not any(shown.endswith(text) for shown in screen):
            yield f"screen text not recovered: {text!r}"
        if line["where"] == "cut" and not (typed[0].startswith(CUT) and is_line(typed[0], text)):
            yield f"the end of this line was not recovered, or not marked: {text!r}"
        if not expected and line["where"] != "cut" and any(text in shown for shown in typed + screen):
            twin = any(other["text"] == text and FOUND_IN[other["where"]] for other in session["lines"])
            if not twin:
                yield f"text that should not be in memory was recovered: {text!r}"
    for row in not_typed(session, rows):
        if not is_uncertain([row]):
            yield f"reported as typed, but it was not: {row['Text']!r}"
    # Recent text runs from some point in the session to its end, with nothing missing or moved.
    kept = [line["text"] for line in session["lines"] if line["where"] not in ("wiped", "none", "printed")]
    last = kept[-len(recent) :]
    if not recent or len(last) < len(recent) or not all(map(is_line, recent, last)):
        yield f"recent typed text is out of order or incomplete: {recent[:3]}..."
    remaining = iter(screen)
    for line in session["lines"]:
        if "screen" in FOUND_IN[line["where"]] and not any(row.endswith(line["text"]) for row in remaining):
            yield f"screen text is out of order from: {line['text']!r}"
            break


def is_unlinked(row):
    return row["Terminal"].startswith("unlinked/")


class Report:
    """What the plugins say about one image."""

    def __init__(self, vol, image, symbols):
        plugins = [
            ["linux.terminals.Text", "--scan"],
            ["linux.terminals.List", "--scan"],
            ["linux.bash.Bash"],
        ]
        with ThreadPoolExecutor() as pool:
            text, terminals, self.history = pool.map(
                lambda plugin: run_plugin(vol, image, symbols, *plugin), plugins
            )
        self.text = [row for row in text if not is_unlinked(row)]
        self.terminals = [row for row in terminals if not is_unlinked(row)]
        self.unlinked = {row["Terminal"]: [] for row in terminals if is_unlinked(row)}
        for row in filter(is_unlinked, text):
            self.unlinked[row["Terminal"]].append(row)
        shared = [row["Devpts"] for row in self.terminals if row["Terminal"].startswith("pts/")]
        self.main = Counter(shared).most_common(1)[0][0] if shared else None

    def terminal(self, session):
        """The listed terminal that a session used. A container's terminals are numbered from 0 again."""
        for row in self.terminals:
            inside = row["Devpts"] != self.main
            if row["Terminal"] == session["terminal"] and inside == session.get("container", False):
                return row
        return None

    def rows(self, terminal):
        return [row for row in self.text if all(row[key] == terminal[key] for key in ("Terminal", "PID"))]

    def commands(self, terminal):
        """What linux.bash recovers from every process on this terminal."""
        attached = {int(pid) for pid in re.findall(r"\((\d+)\)", terminal["Attached"])}
        return [row["Command"] for row in self.history if row["PID"] in attached]


def print_comparison(sessions, report):
    """Counts how many typed lines this plugin and Volatility's own linux.bash each recover."""
    counts = Counter()
    for session in sessions:
        terminal = report.terminal(session)
        shown = [row["Text"] for row in report.rows(terminal)] if terminal else []
        commands = report.commands(terminal) if terminal else []
        for line in session["lines"]:
            if line["where"] in ("key", "printed"):
                continue
            counts[line["where"]] += 1
            counts["all"] += line["where"] != "none"
            if FOUND_IN[line["where"]]:
                counts["recovered"] += any(text.endswith(line["text"]) for text in shown)
            counts["history"] += line["where"] != "none" and line["text"] in commands
    print(f"\n{counts['all']} lines were typed into open terminals.")
    print(f"linux.terminals recovered {counts['recovered']}. linux.bash recovered {counts['history']}.")
    print(
        f"{counts['wiped']} of the lines are passwords typed at hidden prompts, which should not survive in full."
    )
    print(f"{counts['none']} more lines were sent to a shell with no terminal, and cannot be recovered.")


def main(image, symbols, vol="vol"):
    truth = [json.loads(line) for line in Path(f"{image}.truth").read_text().splitlines()]
    report, problems, used, uncertain = Report(vol, image, symbols), 0, [], []
    for session in truth:
        terminal, note = None if session.get("closed") else report.terminal(session), ""
        if session.get("closed"):
            differences = list(check_closed(image, session, report))
            note = " (recovered)" if survived(image, session) else " (its memory was used again)"
        elif not terminal:
            differences = ["terminal not listed"]
        else:
            used.append(terminal)
            used += filter(None, (report.terminal({"terminal": name}) for name in session.get("relays", [])))
            uncertain += filter(lambda row: is_uncertain([row]), not_typed(session, report.rows(terminal)))
            differences = [
                *check_owner(session, terminal, "live" not in Path(image).name),
                *check_session(session, report.rows(terminal)),
            ]
        print(f"{'FAIL' if differences else 'PASS'}  {session['terminal']:8} {session['scenario']}{note}")
        for difference in differences:
            print(f"      {difference}")
        problems += len(differences)
    extra = [row["Terminal"] for row in report.terminals if row not in used and row["Devpts"] != "-"]
    if extra:
        print(f"FAIL  terminals listed that no session used: {extra}")
        problems += len(extra)
    noise = 0
    for name, rows in unrelated(truth, report):
        if is_uncertain(rows):
            noise += 1
            continue
        # Marks alone are not a claim about any text, so a buffer with nothing else is counted above.
        print(f"FAIL  {name} holds no text from any session: {[row['Text'] for row in rows][:3]}")
        problems += 1
    # Left out: closed sessions, lines that only passed through on the way to another session, and lines
    # that were typed just to fill a buffer.
    skipped = ("closed", "relay", "filler")
    print_comparison([item for item in truth if not any(item.get(key) for key in skipped)], report)
    if uncertain or noise:
        print(
            f"Called `uncertain`, and not from any session: {len(uncertain)} typed lines in open terminals, "
            f"and {noise} of the {len(report.unlinked)} unlinked buffers."
        )
    print(f"\n{len(truth)} sessions checked, {problems} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
