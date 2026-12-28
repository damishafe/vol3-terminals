"""Boots both test machines under QEMU, waits for the typing to finish, then saves web1's RAM.

It is saved twice: copied while web1 is running, as <name>-live.raw, then again with web1 paused.

usage: capture.py <kernel> <victim disk> <attacker disk> <output> [megabytes]
"""

import contextlib
import os
import shutil
import socket
import subprocess
import sys
import time

# 5-level paging (la57) must stay off: Volatility lists no processes with it on.
CPU = "max,la57=off,pku=off,smap=off"
TIMEOUT = 600
LINK = "127.0.0.1:4000"


def boot(role, kernel, disk, serial, network, megabytes, *extra):
    number = {"victim": 1, "attacker": 2}[role]
    return subprocess.Popen([
        "qemu-system-x86_64", "-cpu", CPU, "-smp", "2", "-m", str(megabytes), "-kernel", kernel,
        "-append", f"console=ttyS0 root=/dev/sda rw init=/init panic=5 quiet role={role}",
        "-drive", f"file={disk},format=raw,if=ide", "-display", "none", "-no-reboot",
        "-netdev", f"socket,id=net,{network}={LINK}",
        "-device", f"virtio-net-pci,netdev=net,romfile=,mac=52:54:00:00:00:0{number}",
        "-serial", f"file:{serial}", *extra,
    ])  # fmt: skip


def wait_for(marker, serial, machine):
    deadline = time.time() + TIMEOUT
    while time.time() < deadline and machine.poll() is None:
        if os.path.exists(serial) and marker in open(serial, errors="replace").read():
            return
        time.sleep(1)
    raise SystemExit(f"{marker!r} never appeared in {serial}")


def save_memory(monitor, output):
    """Saves the RAM through QEMU's control prompt, then shuts the machine down."""
    with socket.socket(socket.AF_UNIX) as control:
        control.settimeout(TIMEOUT)
        control.connect(monitor)

        def wait_for_prompt():
            reply = b""
            while not reply.endswith(b"(qemu) "):
                reply += control.recv(9999)

        wait_for_prompt()
        control.sendall(f"dump-guest-memory {os.path.abspath(output)}\n".encode())
        wait_for_prompt()
        control.sendall(b"quit\n")
        with contextlib.suppress(ConnectionResetError):
            while control.recv(9999):
                pass


def main(kernel, victim_disk, attacker_disk, output, megabytes="768"):
    monitor = "/tmp/monitor"
    consoles = [f"{output}.victim.log", f"{output}.attacker.log"]
    memory = "/tmp/memory"  # web1's RAM, which can be copied while it runs
    options = [
        "-monitor", f"unix:{monitor},server,nowait", "-machine", "memory-backend=ram",
        "-object", f"memory-backend-file,id=ram,size={megabytes}M,mem-path={memory},share=on",
    ]  # fmt: skip
    victim = boot("victim", kernel, victim_disk, consoles[0], "listen", megabytes, *options)
    time.sleep(1)
    attacker = boot("attacker", kernel, attacker_disk, consoles[1], "connect", 768)
    try:
        wait_for("READY", consoles[0], victim)
        wait_for("TYPING-DONE", consoles[1], attacker)
        time.sleep(2)
        shutil.copyfile(memory, output.replace(".elf", "-live.raw"))
        save_memory(monitor, output)
        victim.wait(30)
    finally:
        victim.kill()
        attacker.kill()


if __name__ == "__main__":
    main(*sys.argv[1:])
