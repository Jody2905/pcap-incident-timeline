# pcap-incident-timeline

**Rebuilding an attack from packet captures, and measuring what encryption, evasion and a threshold-aware attacker take away from network forensics.**

`netfor` reads a packet capture (pcap or pcapng) and rebuilds what happened on the network as an incident timeline: which machine was compromised, and when each step of the attack took place, each one mapped to its MITRE ATT&CK technique. It works on any IPv4 capture. To measure how well it works, it also generates captures of a small finance office where the ground truth is exactly known.

![Kill-chain timeline for the plaintext attack](results/figures/timeline_example.png)

## The question

Network forensics is often taught on old, unencrypted captures, where you can read the malware download straight out of the HTTP stream. Real traffic today is mostly TLS, and real attackers pace themselves. So I asked:

1. Which attack steps can still be rebuilt from traffic when the attacker **encrypts** everything?
2. Which survive when the attacker also **evades**, by randomizing C2 timing, scanning slowly and exfiltrating in small pieces?
3. How much does **one day of normal traffic** (a baseline) help, compared with the fixed thresholds in tutorials and default IDS rules?
4. What does an attacker who **knows the thresholds** have to give up to stay under them, and can chaining weak signals across steps still catch them?

## The setup

**The office.** Twelve workstations, a file server, a finance web app and a DNS resolver, over two hours of a working morning. The normal traffic includes things built to fool naive detectors:

- mail clients that poll every 5 minutes and antivirus updates every 10 minutes (look like beaconing)
- a licence checker that calls one rare server every 15 minutes (the hardest look-alike)
- an accountant's 60 MB cloud backup (looks like exfiltration)
- long random CDN host names (look like DNS tunnelling)
- staff mistyping their passwords (looks like brute force)

**The attack.** It is the same seven steps every time, carried out by workstation 10.20.0.17:

| Step | ATT&CK |
|---|---|
| Malicious file downloaded (a fake "invoice") | T1204.002 / T1105 |
| Command-and-control (C2) beaconing | T1071.001 |
| Internal network scan | T1046 |
| Password brute force against the finance server (SSH) | T1110.001 |
| Lateral movement over SMB | T1021.002 |
| Exfiltration over DNS tunnelling | T1048.003 |
| Exfiltration to cloud storage | T1567.002 |

There are four versions of the attack:

| Version | What changes |
|---|---|
| **plaintext** | The download and C2 use plain HTTP. |
| **encrypted** | The same over TLS. Only the server name (SNI), sizes and timing are visible. |
| **evasive** | Encrypted, plus C2 every 5 min ±50% instead of every 60 s, a 7-minute scan of 80 probes, a slow brute force, slow DNS tunnelling, and the stolen data uploaded as 30 × 1 MB to the backup service the office already uses. |
| **adaptive** | An attacker who has read `detect.py` and stays just under every *baselined* threshold: malware and C2 behind a CDN the whole office uses, 16 probes, 6 password tries, the tool dropped on the file server instead of another PC, and exfiltration capped at 4.5 MB plus about 300 bytes over DNS. |

**Three detector profiles** use the same evidence and the same parser, but judge it differently:

| Profile | How it judges |
|---|---|
| **textbook** | Fixed thresholds over short windows (25 probes in 60 s, 10 logins in 60 s, labels of 40+ characters or 60 queries a minute, one 10 MB upload), and periodicity alone for beaconing. It has no idea what is normal here. |
| **baselined** | Judges over the whole capture, and against one attack-free day: which hosts already use which services, which machines are servers, who uploads where, and how many DNS names are normal. |
| **correlated** | Baselined, plus weak signals: anything reaching half a threshold is kept for a host that shows three or more different attack steps. |

The full experiment uses 5 seeds × 4 attack versions × 3 profiles (60 analyses), plus 10 attack-free days to count false alarms. A finding only counts as a hit if it has the right step, the right host, the right destination, and overlaps the step's real time within 5 minutes. Otherwise it is a false finding.

## Results

![Detection matrix](results/figures/detection_matrix.png)

| Profile | Attack | Steps found | False findings per capture | Victim ranked first |
|---|---|---|---|---|
| textbook | plaintext | 7.0 of 7 | 7.2 | 5 of 5 |
| textbook | encrypted | 6.0 of 7 | 6.4 | 5 of 5 |
| textbook | evasive | 1.0 of 7 | 7.0 | 1 of 5 |
| textbook | adaptive | 0.0 of 7 | 6.0 | 0 of 5 |
| baselined | plaintext | 7.0 of 7 | 0.2 | 5 of 5 |
| baselined | encrypted | 7.0 of 7 | 0.0 | 5 of 5 |
| baselined | evasive | 7.0 of 7 | 0.0 | 5 of 5 |
| baselined | adaptive | 0.0 of 7 | 0.0 | 0 of 5 |
| correlated | plaintext | 7.0 of 7 | 0.4 | 5 of 5 |
| correlated | encrypted | 7.0 of 7 | 0.0 | 5 of 5 |
| correlated | evasive | 7.0 of 7 | 0.0 | 5 of 5 |
| correlated | adaptive | 3.4 of 7 | 0.0 | 5 of 5 |

On the 10 attack-free days, textbook raised **6.7 false findings per day and alarmed on every day**. Baselined and correlated raised none.

![False findings per capture](results/figures/false_findings.png)

### What I found

**1. Encryption alone cost the textbook rules only one step.** Over TLS, the textbook detectors lost the malware download (they can't see the file) but still found the other six steps. Beacon timing, scan patterns, login bursts, DNS names and upload sizes are all visible without decrypting anything. Encryption hides content, but most of the kill chain lives in metadata.

**2. Evasion is what broke them: 7 of 7 fell to 1 of 7.** Against the evasive attacker, the textbook rules found only the lateral movement. Every other step slipped under a short window. Its noise did not drop, so the victim was ranked first in only 1 of 5 captures. An analyst would have been looking at the mail server and the antivirus updates.

**3. Textbook false alarms all came from normal, regular traffic.** All 133 false findings across the 20 attack captures had one of four causes:

| Cause | Count |
|---|---|
| Antivirus updates flagged as C2 | 60 |
| Mail polling flagged as C2 | 33 |
| The licence checker flagged as C2 | 20 |
| The accountant's backup flagged as exfiltration | 20 |

Periodicity alone is a poor beacon detector, because so much legitimate software runs on timers.

**4. One normal day fixed both problems for this attacker.** Baselined detection found all 7 steps in every plaintext, encrypted and evasive capture. It made one false finding in 20 attack captures (a staff member with 8 failed web logins in 23 minutes) and none in 10 attack-free days. It catches the slow attacker by counting over the whole capture instead of a minute. It drops the look-alikes because the baseline shows that host already talks to that service.

**5. But an attacker who knows the thresholds walks under all of them.** The adaptive attacker was found 0 times by both textbook and baselined detection. Staying under the baselined thresholds is not free, though. In a two-hour window it could only:

- move about 4.5 MB to cloud storage and about 300 bytes over DNS (versus 40 MB and 30 KB in the plaintext attack)
- probe 16 host:port pairs instead of 234
- try 6 passwords instead of 40

Each threshold becomes a budget on how much an attacker can do per unit time.

**6. Chaining weak signals caught the attacker who stayed under the thresholds.** Every one of the adaptive attacker's steps was below threshold, but four of them were above half, all on the same machine. The correlated profile:

- found the scan, the brute force and the cloud exfiltration in 5 of 5 captures, and the DNS exfiltration in 2 of 5 (3.4 of 7 steps on average)
- ranked the victim first in all 5
- raised no false findings on attack-free days

Correlation has a cost, though. In one plaintext capture it also kept an innocent weak signal on the victim: 21 ordinary CDN lookups under `fastly-edge.net`, just over half the DNS limit (the baseline day's busiest host made 13). It was the right machine, so nobody would chase the wrong PC, but it is a false line in the timeline. Lowering the bar for one host pulls in that host's normal noise as well as the attacker's quiet steps.

It still missed the download and C2 (hidden behind a CDN the victim already uses) and the lateral movement (onto a server the victim already uses). Those are the steps where blending in costs the attacker nothing.

### What this does and does not show

- **I wrote both the attack and the detectors**, so the baselined profile's 100% on the evasive attack shows that it covers the behaviours I simulated. It does not show it would do this on real traffic. The useful results are the comparisons: what breaks the textbook rules, what the false alarms are made of, and what evasion costs.
- **The office traffic is simpler than a real network.** Zero false findings on attack-free days is optimistic. A real network has new services, new machines and odd jobs every day, which a one-day baseline would flag.
- **The adaptive attacker was tuned against the baselined profile, not the correlated one.** An attacker who also knew about correlation could stay under half of each threshold too, which halves their budget again. That is an arms race, and the finding is the price, not the win.
- IPv4 only. Captures are saved with a 256-byte snap length, the way many sensors save them, so byte counts come from IP headers.

## The incident timeline

Every analysis writes a self-contained HTML page. It shows the kill chain as rows over time, with blue for findings on the most likely compromised host, orange for findings on other hosts, and grey for what actually happened (when ground truth exists). Hover over any bar for its evidence, and the full evidence table sits underneath. The `results/timelines/` folder has one page for each attack version and profile, all for seed 0. Comparing `evasive_textbook.html` with `evasive_baselined.html` shows findings 2 and 4 at a glance.

## Run it

```powershell
cd C:\Projects\pcap-incident-timeline
py -m venv .venv
.venv\Scripts\activate
pip install -e .[test]
pytest -q
netfor experiment --seeds 5
```

The experiment takes about 10–15 minutes, almost all of it spent generating the 35 captures (about 270 MB in `captures/`, which git ignores). On the same Python version, a seed always gives a byte-identical capture. Across Python versions the random traffic can differ slightly: a run in my Linux sandbox and the run on my Windows laptop (Python 3.14) differed by exactly one finding, the `fastly-edge.net` line above. All numbers in this README come from the laptop run in `results/`.

Analyse any capture, including a real one from Wireshark or tcpdump:

```powershell
netfor analyze some.pcap --html timeline.html
netfor analyze today.pcap --baseline normal_day.pcap --correlate --html timeline.html --json findings.json
netfor generate --variant evasive --seed 3       # one synthetic capture plus its .truth.json
```

## How it works

```
src/netfor/
  generate.py    the office and the four attacks, written with scapy; ground truth as JSON
  reader.py      pcap/pcapng parser (dpkt for file reading): TCP connections with byte counts from
                 IP lengths, DNS queries and answers, TLS SNI, HTTP requests/responses, file type
                 of downloads (Windows program, archive containing an .exe, ...)
  detect.py      seven detectors, the baseline, the three profiles, chaining findings by host
  timeline.py    scoring against ground truth, and the HTML timeline
  experiment.py  the full comparison, tables and figures
  cli.py         netfor generate | analyze | experiment
tests/           parser on hand-built packets, fast vs slow attacks, quiet normal day, scoring rules
results/         summary.md, CSVs (every stage result and every false finding), figures, timelines
```

Nothing in the generated captures is real malware. The "malicious download" is random bytes behind a Windows-program header, so it looks like an .exe to a file-type check and does nothing.
