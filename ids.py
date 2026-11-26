"""
simple-ids — a minimal intrusion detection system built from scratch.

v1 detects (from live packet capture):
  - Port scan   : one source IP hitting many distinct destination ports
                  in a short window
  - SYN flood   : one source IP sending many SYN packets with few/no
                  completed handshakes

v2 adds:
  - ICMP flood  : one source IP sending many ICMP echo requests (pings)
                  in a short window
  - SSH brute force : one source IP with many failed SSH logins in a
                  short window, found by tailing /var/log/auth.log

Run with sudo (raw sockets + reading auth.log both need it):
    sudo python3 ids.py --iface eth0

Designed to be tested against a VM running this script, scanned from a
second VM with nmap/hping3/ssh (e.g. `nmap -sS -p 1-200 <target-ip>`,
`hping3 --icmp --flood <target-ip>`, repeated wrong-password `ssh` logins).
"""

import argparse
import csv
import os
import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field

from scapy.all import sniff, TCP, ICMP, IP


# ---------------------------------------------------------------------------
# Config (tune these after watching normal traffic on your network for a bit)
# ---------------------------------------------------------------------------

PORT_SCAN_WINDOW_SECONDS = 5      # look at activity in the last N seconds
PORT_SCAN_DISTINCT_PORTS = 10     # ...and alert if an IP hit >= this many distinct ports

SYN_FLOOD_WINDOW_SECONDS = 5
SYN_FLOOD_COUNT_THRESHOLD = 50    # ...and alert if an IP sent >= this many SYNs

ICMP_FLOOD_WINDOW_SECONDS = 5
ICMP_FLOOD_COUNT_THRESHOLD = 50   # ...and alert if an IP sent >= this many ICMP echo requests

SSH_BRUTE_WINDOW_SECONDS = 30
SSH_BRUTE_FAIL_THRESHOLD = 5      # ...and alert if an IP has >= this many failed logins
AUTH_LOG_PATH = "/var/log/auth.log"

ALERT_COOLDOWN_SECONDS = 10       # don't re-alert on the same IP+type more than once per cooldown

LOG_FILE = "ids_alerts.csv"


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

@dataclass
class IPActivity:
    port_hits: deque = field(default_factory=deque)      # (ts, dst_port) per TCP packet
    syn_hits: deque = field(default_factory=deque)        # (ts,) per SYN-only packet
    icmp_hits: deque = field(default_factory=deque)       # (ts,) per ICMP echo request
    ssh_fail_hits: deque = field(default_factory=deque)   # (ts,) per failed SSH login
    last_alert: dict = field(default_factory=dict)        # alert_type -> last alert time


activity = defaultdict(IPActivity)
activity_lock = threading.Lock()  # packet thread and auth.log thread both touch `activity`


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

def init_log():
    with open(LOG_FILE, "w", newline="") as f:
        csv.writer(f).writerow(["timestamp", "alert_type", "src_ip", "detail"])


def log_alert(alert_type, src_ip, detail):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"[ALERT] {ts} | {alert_type} | {src_ip} | {detail}")
    with open(LOG_FILE, "a", newline="") as f:
        csv.writer(f).writerow([ts, alert_type, src_ip, detail])


def should_alert(ip_state: IPActivity, alert_type: str, now: float) -> bool:
    last = ip_state.last_alert.get(alert_type, 0)
    if now - last >= ALERT_COOLDOWN_SECONDS:
        ip_state.last_alert[alert_type] = now
        return True
    return False


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

def prune_old(dq: deque, now: float, window: float):
    while dq and now - dq[0][0] > window:
        dq.popleft()


def check_port_scan(src_ip: str, now: float):
    state = activity[src_ip]
    prune_old(state.port_hits, now, PORT_SCAN_WINDOW_SECONDS)
    distinct_ports = {port for _, port in state.port_hits}
    if len(distinct_ports) >= PORT_SCAN_DISTINCT_PORTS and should_alert(state, "PORT_SCAN", now):
        log_alert(
            "PORT_SCAN", src_ip,
            f"{len(distinct_ports)} distinct ports in last {PORT_SCAN_WINDOW_SECONDS}s"
        )


def check_syn_flood(src_ip: str, now: float):
    state = activity[src_ip]
    prune_old(state.syn_hits, now, SYN_FLOOD_WINDOW_SECONDS)
    count = len(state.syn_hits)
    if count >= SYN_FLOOD_COUNT_THRESHOLD and should_alert(state, "SYN_FLOOD", now):
        log_alert(
            "SYN_FLOOD", src_ip,
            f"{count} SYN packets in last {SYN_FLOOD_WINDOW_SECONDS}s"
        )


def check_icmp_flood(src_ip: str, now: float):
    state = activity[src_ip]
    prune_old(state.icmp_hits, now, ICMP_FLOOD_WINDOW_SECONDS)
    count = len(state.icmp_hits)
    if count >= ICMP_FLOOD_COUNT_THRESHOLD and should_alert(state, "ICMP_FLOOD", now):
        log_alert(
            "ICMP_FLOOD", src_ip,
            f"{count} ICMP echo requests in last {ICMP_FLOOD_WINDOW_SECONDS}s"
        )


def check_ssh_brute(src_ip: str, now: float):
    state = activity[src_ip]
    prune_old(state.ssh_fail_hits, now, SSH_BRUTE_WINDOW_SECONDS)
    count = len(state.ssh_fail_hits)
    if count >= SSH_BRUTE_FAIL_THRESHOLD and should_alert(state, "SSH_BRUTE_FORCE", now):
        log_alert(
            "SSH_BRUTE_FORCE", src_ip,
            f"{count} failed SSH logins in last {SSH_BRUTE_WINDOW_SECONDS}s"
        )


# ---------------------------------------------------------------------------
# Packet handling (port scan / SYN flood / ICMP flood)
# ---------------------------------------------------------------------------

def handle_packet(pkt):
    if not pkt.haslayer(IP):
        return

    src_ip = pkt[IP].src
    now = time.time()

    with activity_lock:
        state = activity[src_ip]

        if pkt.haslayer(TCP):
            dst_port = pkt[TCP].dport
            flags = pkt[TCP].flags
            state.port_hits.append((now, dst_port))
            check_port_scan(src_ip, now)

            # SYN flag set, ACK not set -> a connection attempt (SYN), not
            # part of an established handshake reply
            if flags & 0x02 and not flags & 0x10:
                state.syn_hits.append((now,))
                check_syn_flood(src_ip, now)

        elif pkt.haslayer(ICMP):
            # type 8 = echo request (a ping)
            if pkt[ICMP].type == 8:
                state.icmp_hits.append((now,))
                check_icmp_flood(src_ip, now)


# ---------------------------------------------------------------------------
# auth.log tailing (SSH brute force)
# ---------------------------------------------------------------------------

# Matches lines like:
# "Failed password for invalid user admin from 192.168.56.3 port 51234 ssh2"
# "Failed password for root from 192.168.56.3 port 51234 ssh2"
FAILED_SSH_RE = re.compile(r"Failed password for .* from (\d+\.\d+\.\d+\.\d+)")


def tail_auth_log(path: str):
    """Follow auth.log like `tail -f`, feeding failed-login lines into detection."""
    if not os.path.exists(path):
        print(f"[!] {path} not found — SSH brute-force detection disabled "
              f"(this is normal on a fresh VM with no SSH attempts yet, or if "
              f"your distro logs to journald instead of {path})")
        return

    with open(path, "r") as f:
        f.seek(0, os.SEEK_END)  # start at the end, only watch new lines
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            match = FAILED_SSH_RE.search(line)
            if match:
                src_ip = match.group(1)
                now = time.time()
                with activity_lock:
                    state = activity[src_ip]
                    state.ssh_fail_hits.append((now,))
                    check_ssh_brute(src_ip, now)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Minimal from-scratch IDS")
    parser.add_argument("--iface", required=True, help="Network interface to sniff on, e.g. eth0")
    parser.add_argument("--auth-log", default=AUTH_LOG_PATH,
                         help=f"Path to auth log for SSH brute-force detection (default: {AUTH_LOG_PATH})")
    args = parser.parse_args()

    init_log()
    print(f"[*] simple-ids listening on {args.iface} — alerts logged to {LOG_FILE}")
    print(f"[*] port-scan: >= {PORT_SCAN_DISTINCT_PORTS} ports / {PORT_SCAN_WINDOW_SECONDS}s | "
          f"syn-flood: >= {SYN_FLOOD_COUNT_THRESHOLD} SYNs / {SYN_FLOOD_WINDOW_SECONDS}s | "
          f"icmp-flood: >= {ICMP_FLOOD_COUNT_THRESHOLD} pings / {ICMP_FLOOD_WINDOW_SECONDS}s | "
          f"ssh-brute: >= {SSH_BRUTE_FAIL_THRESHOLD} fails / {SSH_BRUTE_WINDOW_SECONDS}s")

    log_thread = threading.Thread(target=tail_auth_log, args=(args.auth_log,), daemon=True)
    log_thread.start()

    sniff(iface=args.iface, prn=handle_packet, store=False)


if __name__ == "__main__":
    main()
