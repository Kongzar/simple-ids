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
