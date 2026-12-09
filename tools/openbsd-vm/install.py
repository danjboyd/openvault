#!/usr/bin/env python3
"""Install OpenBSD into a QEMU/KVM disk image, unattended, over the serial
console. Used to build and test OpenVault on its primary server platform
(spec § Platforms; DECISIONS F3).

    install.py WORKDIR VERSION ROOT_PASSWORD

WORKDIR must hold miniroot<ver>.img (already signify-verified by the caller).
Produces WORKDIR/obsd.qcow2 and halts the guest when the install completes.
Only the Python standard library is used.
"""

import os
import re
import socket
import subprocess
import sys
import time

SERIAL_PORT = 45001


def sendkeys(mon_path: str, text: str) -> None:
    """Type `text` on the guest's PS/2 keyboard through the QEMU monitor."""
    names = {" ": "spc", "\n": "ret", "-": "minus", ".": "dot", "/": "slash"}
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(mon_path)
    for ch in text:
        key = names.get(ch, ch)
        s.sendall(f"sendkey {key}\n".encode())
        time.sleep(0.08)
    time.sleep(0.3)
    s.close()


class Console:
    def __init__(self, port: int, log_path: str):
        deadline = time.time() + 30
        while True:
            try:
                self.sock = socket.create_connection(("127.0.0.1", port), timeout=1)
                break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.2)
        self.sock.settimeout(0.5)
        self.buf = ""
        self.mark = 0  # buffer offset after our last answer
        self.log = open(log_path, "a", encoding="utf-8", errors="replace")

    def pump(self) -> None:
        try:
            data = self.sock.recv(65536)
        except socket.timeout:
            return
        if not data:
            raise EOFError("serial console closed")
        text = data.decode("latin-1")
        self.log.write(text)
        self.log.flush()
        self.buf += text

    def pending(self) -> str:
        return self.buf[self.mark:]

    def answer(self, text: str) -> None:
        self.mark = len(self.buf)
        self.sock.sendall((text + "\r").encode())


# (name, prompt regex anchored at the end of new output, answer or callable)
def plan(version: str, password: str):
    disk_choice = {"asked": False, "disk": None}

    def root_disk(con: Console) -> str:
        if not disk_choice["asked"]:
            disk_choice["asked"] = True
            return "?"
        # Pick the ~20 GB virtio disk from the '?' listing.
        for m in re.finditer(r"(sd\d+): .*?(\d+)MB", con.buf):
            if int(m.group(2)) > 10000:
                disk_choice["disk"] = m.group(1)
        if not disk_choice["disk"]:
            raise RuntimeError("could not identify target disk")
        return disk_choice["disk"]

    sets_answered = {"n": 0}

    def sets(_con: Console) -> str:
        sets_answered["n"] += 1
        return "-x* -game*" if sets_answered["n"] == 1 else "done"

    return [
        ("install", r"\(I\)nstall, \(U\)pgrade, \(A\)utoinstall or \(S\)hell\? $", "I"),
        ("keyboard", r"keyboard layout.*\] $", ""),
        ("term", r"Terminal type\? \[\w+\] $", ""),
        ("hostname", r"System hostname\? .*$", "obsd"),
        ("iface", r"Network interface to configure\? .*\] $", ""),
        ("ipv4", r"IPv4 address for \w+\? .*\] $", "autoconf"),
        ("ipv6", r"IPv6 address for \w+\? .*\] $", "none"),
        ("domain", r"DNS domain name\? .*\] $", ""),
        ("dns", r"DNS nameservers\? .*\] $", ""),
        ("rootpw2", r"Password for root account\? \(again\) $", password),
        ("rootpw", r"Password for root account\? \(will not echo\) $", password),
        ("sshd", r"Start sshd\(8\) by default\? \[\w+\] $", "yes"),
        ("x11", r"Do you expect to run the X Window System\? \[\w+\] $", "no"),
        ("com0", r"Change the default console to com0\? \[\w+\] $", "yes"),
        ("speed", r"Which speed should com0 use\? .*\] $", ""),
        ("user", r"Setup a user\? .*\] $", "no"),
        ("rootssh", r"Allow root ssh login\? .*\] $", "yes"),
        ("tz", r"What timezone are you in\? .*\] $", "UTC"),
        ("disk", r"Which disk is the root disk\? .*\] $", root_disk),
        ("encrypt", r"Encrypt the root disk.*\] $", "no"),
        ("whole", r"Use \(W\)hole disk.*\] $", "W"),
        ("layout", r"Use \(A\)uto layout.*\] $", "a"),
        ("initdisk", r"Which disk do you wish to initialize\? .*\] $", "done"),
        ("location_done", r"Location of sets\? .*\[done\] $", "done"),
        ("location", r"Location of sets\? .*\] $", "http"),
        ("proxy", r"HTTP proxy URL\? .*\] $", "none"),
        ("server", r"HTTP Server\? \(hostname.*\) (\[[^]]*\] )?$", "cdn.openbsd.org"),
        ("dir", r"Server directory\? .*\] $", f"pub/OpenBSD/{version}/amd64"),
        ("sets", r"Set name\(s\)\? .*\] $", sets),
        ("noverify", r"Continue without verification\? .*\] $", "no"),
        ("time", r"Time appears wrong\. Set to .*\] $", "yes"),
        ("finish", r"Exit to \(S\)hell, \(H\)alt or \(R\)eboot\? .*\] $", "H"),
    ]


def main() -> int:
    workdir, version, password = sys.argv[1], sys.argv[2], sys.argv[3]
    ver = version.replace(".", "")
    os.chdir(workdir)
    if not os.path.exists("obsd.qcow2"):
        subprocess.run(["qemu-img", "create", "-f", "qcow2", "obsd.qcow2", "20G"], check=True)
    mon = os.path.join(workdir, "mon.sock")
    if os.path.exists(mon):
        os.unlink(mon)
    qemu = subprocess.Popen([
        "qemu-system-x86_64", "-enable-kvm", "-m", "2048", "-smp", "2",
        "-display", "none", "-vga", "std",
        "-serial", f"tcp:127.0.0.1:{SERIAL_PORT},server=on,wait=off",
        "-monitor", f"unix:{mon},server=on,wait=off",
        "-drive", "if=none,id=d0,file=obsd.qcow2,format=qcow2",
        "-device", "virtio-blk-pci,drive=d0,bootindex=2",
        "-drive", f"if=none,id=d1,file=miniroot{ver}.img,format=raw,snapshot=on",
        "-device", "virtio-blk-pci,drive=d1,bootindex=1",
        "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0",
    ])
    try:
        con = Console(SERIAL_PORT, "install.log")
        # The boot loader prompts on the VGA console with a 5 s timeout.
        # Switch it to the serial console by typing on the PS/2 keyboard.
        time.sleep(2.5)
        sendkeys(mon, "set tty com0\n")
        steps = plan(version, password)
        deadline = time.time() + 3600
        booted = False
        while time.time() < deadline:
            con.pump()
            new = con.pending()
            if not booted and re.search(r"boot> ?$", new):
                booted = True
                con.answer("boot")
                continue
            if "The operating system has halted" in new or "Please press any key to reboot" in new:
                print("install complete; guest halted")
                return 0
            for name, pattern, ans in steps:
                if re.search(pattern, new, re.S):
                    text = ans(con) if callable(ans) else ans
                    shown = "<password>" if text == password else repr(text)
                    print(f"[{name}] -> {shown}", flush=True)
                    con.answer(text)
                    break
        print("timed out; see install.log")
        return 1
    finally:
        time.sleep(1)
        qemu.terminate()
        qemu.wait(timeout=30)


if __name__ == "__main__":
    sys.exit(main())
