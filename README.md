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
