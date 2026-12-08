#!/usr/bin/env python3
"""openvps-port-audit: list listening ports and flag the ones exposed to the internet.

Pure Python 3, no dependencies. Reads /proc/net/tcp and /proc/net/tcp6, and
falls back to `ss -ltn` when /proc is not available.

Usage: python3 port_audit.py [--allow 22,80,443] [--all] [--json]

A listening socket bound to 0.0.0.0, ::, or a non-loopback address is public.
Any public port that is not in --allow makes the tool exit 1, so it works as a
cron or monitoring check after a firewall or service change.
"""
import argparse
import json
import os
import socket
import struct
import subprocess
import sys

LISTEN = "0A"

# Ports people expect to see open; only used to label the output.
COMMON = {
    22: "ssh", 25: "smtp", 53: "dns", 80: "http", 443: "https",
    587: "submission", 993: "imaps", 3306: "mysql", 5432: "postgres",
    6379: "redis", 8080: "http-alt", 8443: "https-alt", 27017: "mongodb",
}


def parse_hex_addr(text, family):
    """"0100007F:0016" -> (ip, port)."""
    raw, port_hex = text.split(":")
    port = int(port_hex, 16)
    if family == 4:
        packed = struct.pack("<I", int(raw, 16))
        ip = socket.inet_ntop(socket.AF_INET, packed)
    else:
        # /proc stores each 32-bit word in host order.
        words = [raw[i:i + 8] for i in range(0, len(raw), 8)]
        packed = b"".join(struct.pack("<I", int(w, 16)) for w in words)
        ip = socket.inet_ntop(socket.AF_INET6, packed)
        if ip.startswith("::ffff:"):
            ip = ip[7:]
    return ip, port


def from_proc():
    """Return [(ip, port, family, inode)] from /proc/net/tcp*. Raises OSError."""
    found = []
    for path, family in (("/proc/net/tcp", 4), ("/proc/net/tcp6", 6)):
        try:
            with open(path, "r", encoding="utf-8") as f:
                lines = f.read().splitlines()[1:]
        except OSError:
            if family == 4:
                raise
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10 or parts[3] != LISTEN:
                continue
            try:
                ip, port = parse_hex_addr(parts[1], family)
            except (ValueError, OSError, struct.error):
                continue
            found.append((ip, port, family, parts[9]))
    return found


def from_ss():
    """Fallback: parse `ss -ltnH` output."""
    run = subprocess.run(["ss", "-ltnH"], capture_output=True, text=True, timeout=30)
    if run.returncode != 0:
        raise OSError((run.stderr or "ss failed").strip())
    found = []
    for line in run.stdout.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        local = parts[3]
        host, _, port_text = local.rpartition(":")
        port = int(port_text)
        host = host.strip("[]")
        if host in ("*", "0.0.0.0"):
            ip = "0.0.0.0"
        elif host in ("::", "[::]"):
            ip = "::"
        else:
            ip = host
        found.append((ip, port, 6 if ":" in ip else 4, ""))
    return found


def is_loopback(ip):
    return ip.startswith("127.") or ip == "::1"


def is_public(ip):
    if ip in ("0.0.0.0", "::", "*"):
        return True
    return not is_loopback(ip)


def owner_of(inode):
    """Best-effort: find the process that owns a socket inode. Needs read access."""
    if not inode or inode == "0":
        return ""
    target = "socket:[%s]" % inode
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return ""
    for pid in pids:
        fd_dir = "/proc/%s/fd" % pid
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                if os.readlink(os.path.join(fd_dir, fd)) == target:
                    with open("/proc/%s/comm" % pid, "r", encoding="utf-8") as f:
                        return "%s(%s)" % (f.read().strip(), pid)
            except OSError:
                continue
    return ""


def collect():
    try:
        rows = from_proc()
        source = "/proc/net/tcp"
    except OSError:
        rows = from_ss()
        source = "ss -ltn"
    out = []
    seen = set()
    for ip, port, family, inode in rows:
        key = (ip, port)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "port": port,
            "address": ip,
            "family": family,
            "public": is_public(ip),
            "service": COMMON.get(port, ""),
            "owner": owner_of(inode) if inode else "",
        })
    out.sort(key=lambda r: (r["port"], r["address"]))
    return out, source


def main():
    ap = argparse.ArgumentParser(description="Audit listening ports for public exposure")
    ap.add_argument("--allow", default="", help="comma separated ports that are allowed to be public, e.g. 22,80,443")
    ap.add_argument("--all", action="store_true", help="also list loopback-only sockets")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    a = ap.parse_args()

    allowed = set()
    for piece in a.allow.replace(" ", ",").split(","):
        if piece:
            try:
                allowed.add(int(piece))
            except ValueError:
                print("bad --allow value: %r" % piece)
                return 2

    try:
        rows, source = collect()
    except (OSError, subprocess.SubprocessError) as e:
        print("could not read listening sockets: %s" % e)
        return 2

    public = [r for r in rows if r["public"]]
    unexpected = [r for r in public if r["port"] not in allowed]
    report = {
        "source": source,
        "allowed_public_ports": sorted(allowed),
        "listening": rows,
        "public_ports": sorted({r["port"] for r in public}),
        "unexpected_public_ports": sorted({r["port"] for r in unexpected}),
        "ok": not unexpected,
    }

    if a.json:
        print(json.dumps(report, indent=2))
    else:
        print("port-audit: %d listening socket(s) from %s" % (len(rows), source))
        for r in rows:
            if not r["public"] and not a.all:
                continue
            print("%-8s %-22s %-5s %s%s" % (
                ("PUBLIC" if r["public"] else "local"),
                "%s:%d" % (r["address"], r["port"]),
                r["service"],
                r["owner"],
                "" if r["public"] else "",
            ))
        if allowed:
            print("allowed public ports: %s" % ",".join(str(p) for p in sorted(allowed)))
        if unexpected:
            print("UNEXPECTED public port(s): %s" % ",".join(str(p) for p in report["unexpected_public_ports"]))
        print("RESULT  %s" % ("OK" if report["ok"] else "PROBLEM"))

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
