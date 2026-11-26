 HEAD
# simple-ids

**A network intrusion detection system built from scratch in Python — no Suricata, no Snort, no detection framework. Just raw packets, a sliding time window per source IP, and signature logic written and tested by hand.**

![Kali nmap scan against the target VM](images/01-kali-nmap-scan.jpg)

---

## Why I built this

I wanted to understand *how* signature-based detection actually works under the hood, instead of configuring a tool that already does it. So I wrote the packet capture, the per-IP state tracking, and the detection rules myself with `scapy`, then proved it against real attack traffic in a two-VM lab I built in VirtualBox — one VM attacking, one VM detecting.

This is a learning project, not a production IDS, and the README says so honestly throughout.

## Architecture

![Architecture diagram](images/architecture.svg)

- A **Kali VM** generates real attack traffic (`nmap`, `hping3`, bad-password `ssh`) over an isolated VirtualBox host-only network.
- An **Ubuntu Server VM** runs `ids.py`, which has two concurrent threads:
  - a `scapy.sniff()` loop watching live packets for port scans, SYN floods, and ICMP floods
  - a background thread tailing `/var/log/auth.log` for failed SSH logins
- Both threads write into one shared `activity` dict (protected by a `Lock`, since they run concurrently), and alerts are written to the console and `ids_alerts.csv`.

## What it detects

| Signature | How | Threshold |
|---|---|---|
| Port scan | distinct destination ports per source IP in a time window | ≥10 ports / 5s |
| SYN flood | SYN packets with no completed handshake, per source IP | ≥50 SYNs / 5s |
| ICMP flood | ICMP echo requests (pings) per source IP | ≥50 pings / 5s |
| SSH brute force | failed logins per source IP, parsed from `/var/log/auth.log` | ≥5 fails / 30s |

Every signature uses the same pattern: a `deque` of timestamps per source IP, pruned to a sliding window, checked against a threshold, with a cooldown so one ongoing attack doesn't spam the alert log.

## Proof it works

Both detectors below were triggered by real attacks launched from the Kali VM and caught live by `ids.py` on the Ubuntu VM — not simulated or faked output.

**ICMP flood**, triggered by `hping3 --icmp --flood` from Kali:

![ICMP flood alert firing](images/02-icmp-flood-alert.jpg)

**SSH brute force**, triggered by repeated failed `ssh` logins, detected by tailing `auth.log` in a background thread:

![SSH brute-force alert firing](images/03-ssh-bruteforce-alert.jpg)

Raw alert lines from these runs:

```
[ALERT] 2026-11-12 15:55:28 | PORT_SCAN       | 192.168.56.3 | 10 distinct ports in last 5s
[ALERT] 2026-11-12 15:55:28 | SYN_FLOOD       | 192.168.56.3 | 50 SYN packets in last 5s
[ALERT] 2026-11-12 21:35:34 | ICMP_FLOOD      | 192.168.56.3 | 50 ICMP echo requests in last 5s
[ALERT] 2026-11-12 21:35:44 | ICMP_FLOOD      | 192.168.56.3 | 1400 ICMP echo requests in last 5s
[ALERT] 2026-11-13 09:43:48 | SSH_BRUTE_FORCE | 192.168.56.3 | 3 failed SSH logins in last 30s
```
(the SSH line was captured with the threshold temporarily lowered to 3 to make testing faster; the shipped default is 5)

## Skills demonstrated

- **Packet-level networking** — reading raw TCP/ICMP/IP headers and flags directly with `scapy`, rather than relying on a library's built-in pattern matching
- **Concurrent programming** — two threads (packet sniffer + log tailer) sharing state safely with a `threading.Lock`
- **Detection logic design** — sliding time windows, per-source-IP state, alert cooldowns — the same fundamental pattern used in real IDS/SIEM tooling
- **Linux system administration** — VirtualBox networking (host-only networks, interface naming), systemd service management, log file formats (`/var/log/auth.log`), `sshd` hardening behavior (`MaxStartups`)
- **Offensive tooling, used defensively** — `nmap`, `hping3`, and SSH brute-force attempts, run against my own lab to validate the detector, never against anything I don't own
- **Debugging under real conditions** — diagnosing a VirtualBox shared-folder config, a wrong network interface name, a locked-out VM recovered via GRUB recovery mode, and `sshd`'s own connection throttling kicking in mid-test

## Setup

```bash
sudo apt update
sudo apt install python3-scapy openssh-server -y
```

## Run it

```bash
sudo python3 ids.py --iface enp0s8
```
(use `ip a` to find your actual interface name — it won't always be `eth0`)

## Testing it yourself

From a second VM on the same network:

```bash
# Port scan
nmap -sS -p 1-200 <target-ip>

# SYN flood (lab only)
sudo hping3 -S -p 80 --flood <target-ip>

# ICMP flood (lab only)
sudo hping3 --icmp --flood <target-ip>

# SSH brute force
ssh -o StrictHostKeyChecking=accept-new wronguser@<target-ip>
```

**Worth knowing:** `sshd` has its own flood protection (`MaxStartups`) that silently drops connection attempts if too many pile up at once — a tight loop of rapid SSH attempts can trip *that* before it trips this detector, showing up as `Connection refused`. A few spaced-out attempts work more reliably than a fast loop. That's `sshd` hardening working as intended, not a bug here.

On distros that log to `journald` only (not `/var/log/auth.log`), SSH brute-force detection won't find anything — noted as a v3 idea below.

## What I learned building this

- Why real IDS tools use sliding windows instead of simple counters, and how easy it is to get the window math subtly wrong
- That meaningful attacks aren't only visible on the wire — a brute-force attempt is a *log* signal, not a packet signal, which is why this needed two different detection mechanisms, not one
- How `sshd`'s own built-in protections can interfere with testing your own detector, and why that's a feature, not a bug, to account for
- That setting up a clean two-VM lab (networking, shared folders, keyboard layout mismatches, locked-out recovery) is its own skill, separate from the code itself

## Roadmap / v3 ideas

- Write alerts to SQLite instead of CSV, with a small query/report script
- Allowlist for known-good IPs
- Support `journald` as an alternative source for SSH brute-force detection
- Clean up stale entries in the `activity` dict over time (currently grows unbounded — fine for a short lab demo, not for long-running use)

## Notes

Built as a learning project to understand detection logic directly, not as a production IDS. No attempt is made to handle evasion techniques (fragmentation, decoy IPs, slow scans spanning hours).
=======
[README .md](https://github.com/user-attachments/files/35451290/README.md)
# simple-ids

A minimal intrusion detection system built from scratch in Python with
`scapy` — no detection framework, no Suricata/Snort rules engine. The
point is to understand *how* signature-based detection works, not just
use a tool that already does it.

## What it detects

**v1:**
- **Port scans** — a source IP hitting a configurable number of distinct
  destination ports within a short time window
- **SYN floods** — a source IP sending a high volume of SYN packets
  (connection attempts) in a short time window

**v2 adds:**
- **ICMP floods** — a source IP sending a high volume of ICMP echo
  requests (pings) in a short window
- **SSH brute force** — a source IP racking up repeated failed SSH
  logins in a short window, found by tailing `/var/log/auth.log` in a
  background thread (separate from the packet-sniffing loop, since this
  is a log-file signal rather than something visible on the wire)

All four use a sliding time window per source IP, tracked in memory,
with a cooldown so one ongoing attack doesn't spam the alert log.

## Setup (on your target VM)

```bash
sudo apt update && sudo apt install python3-pip -y
pip3 install scapy
```

## Run it

```bash
sudo python3 ids.py --iface eth0
```

(use `ip a` to confirm your interface name — on VirtualBox host-only/internal
networks it's often `enp0s3` or similar, not always `eth0`)

Alerts print to the console and get appended to `ids_alerts.csv`:

```
timestamp,alert_type,src_ip,detail
2026-11-10 14:02:33,PORT_SCAN,192.168.56.101,12 distinct ports in last 5s
```

## Testing it (from your attacker VM)

Port scan:
```bash
nmap -sS -p 1-200 <target-vm-ip>
```

SYN flood (lab only — same guardrail as the DoS lab, only point this at
your own VM):
```bash
sudo hping3 -S -p 80 --flood <target-vm-ip>
```

ICMP flood (same guardrail — lab VM only):
```bash
sudo hping3 --icmp --flood <target-vm-ip>
```

SSH brute force — if the target VM has `openssh-server` installed, try
logging in with a wrong password a few times in a row from the
attacker VM:
```bash
ssh -o StrictHostKeyChecking=accept-new wronguser@<target-vm-ip>
```
Type anything at the password prompt, let it fail, and repeat a
handful of times. The repeated "Failed password" lines landing in
`/var/log/auth.log` are what the detector is watching for.

**A real gotcha worth knowing:** sshd has its own built-in flood
protection (`MaxStartups`), which starts silently dropping new
connection attempts if too many unauthenticated sessions pile up in
a short window. A tight loop of 6+ rapid SSH attempts can trip this
*before* it trips your own detector, showing up as `Connection
refused` instead of a password prompt. A few spaced-out attempts
work more reliably than a fast loop — this is sshd's own hardening
working as intended, not a bug in the detector.

You should see `PORT_SCAN`, `SYN_FLOOD`, `ICMP_FLOOD`, and
`SSH_BRUTE_FORCE` alerts appear within a few seconds of each.

**Note:** on some distros (anything using journald only, like newer
Fedora or some minimal images), SSH failures don't land in
`/var/log/auth.log` at all. Ubuntu Server logs there by default, so
this should work out of the box on the target VM. If you ever move
this to a journald-only system, you'd swap the `tail_auth_log` function
for one that reads `journalctl -f -u ssh` instead — noted as a v3 idea
below.

## Tested output

All four detectors were run and verified against real attack traffic
generated from a second VM (Kali) on the same VirtualBox host-only
network, targeting an Ubuntu Server VM running `ids.py`. Actual alert
lines from that run:

```
[ALERT] 2026-11-12 15:55:28 | PORT_SCAN      | 192.168.56.3 | 10 distinct ports in last 5s
[ALERT] 2026-11-12 15:55:28 | SYN_FLOOD      | 192.168.56.3 | 50 SYN packets in last 5s
[ALERT] 2026-11-12 21:35:34 | ICMP_FLOOD     | 192.168.56.3 | 50 ICMP echo requests in last 5s
[ALERT] 2026-11-12 21:35:44 | ICMP_FLOOD     | 192.168.56.3 | 1400 ICMP echo requests in last 5s
[ALERT] 2026-11-13 09:43:48 | SSH_BRUTE_FORCE | 192.168.56.3 | 3 failed SSH logins in last 30s
```

(the SSH line was captured with the threshold temporarily lowered to
3 failures to make testing faster given the `MaxStartups` note above
— the shipped default is 5)

## Tuning

The thresholds at the top of `ids.py` (`PORT_SCAN_DISTINCT_PORTS`,
`SYN_FLOOD_COUNT_THRESHOLD`, window sizes) are deliberately simple
constants — tune them by watching your own normal VM traffic for false
positives before relying on the defaults.

## Roadmap / ideas for v3

- Write alerts to SQLite instead of CSV, add a tiny query/report script
- Allowlist for known-good IPs (e.g. your own monitoring host)
- Compare a threaded sniff loop vs `AsyncSniffer` for performance
- Support journald as an alternative to `/var/log/auth.log` for SSH
  brute-force detection, for distros that don't log there
- Clean up stale entries in the `activity` dict over time (currently
  grows forever — fine for a short lab demo, not for long-running use)

## Notes

Built as a learning project to understand detection logic directly,
not as a production IDS — no attempt is made to handle evasion
techniques (fragmentation, decoy IPs, slow scans spanning hours, etc.).
>>>>>>> f67b6a3faddc49b1bd77e9974f598611701d13d1
