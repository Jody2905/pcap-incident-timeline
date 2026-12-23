# Results (5 seeds per variant)

## Attack steps found (share of captures)

| Step | textbook / plaintext | textbook / encrypted | textbook / evasive | textbook / adaptive | baselined / plaintext | baselined / encrypted | baselined / evasive | baselined / adaptive | correlated / plaintext | correlated / encrypted | correlated / evasive | correlated / adaptive |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Malicious file downloaded | 100% | 0% | 0% | 0% | 100% | 100% | 100% | 0% | 100% | 100% | 100% | 0% |
| Command-and-control beaconing | 100% | 100% | 0% | 0% | 100% | 100% | 100% | 0% | 100% | 100% | 100% | 0% |
| Internal network scan | 100% | 100% | 0% | 0% | 100% | 100% | 100% | 0% | 100% | 100% | 100% | 100% |
| Password brute force | 100% | 100% | 0% | 0% | 100% | 100% | 100% | 0% | 100% | 100% | 100% | 100% |
| Lateral movement | 100% | 100% | 100% | 0% | 100% | 100% | 100% | 0% | 100% | 100% | 100% | 0% |
| Exfiltration over DNS | 100% | 100% | 0% | 0% | 100% | 100% | 100% | 0% | 100% | 100% | 100% | 40% |
| Exfiltration to cloud storage | 100% | 100% | 0% | 0% | 100% | 100% | 100% | 0% | 100% | 100% | 100% | 100% |

## False findings and ranking

| Profile | Variant | Steps found | False findings per capture | Victim ranked first |
|---|---|---|---|---|
| textbook | plaintext | 7.0 of 7 | 7.2 | 100% |
| textbook | encrypted | 6.0 of 7 | 6.4 | 100% |
| textbook | evasive | 1.0 of 7 | 7.0 | 20% |
| textbook | adaptive | 0.0 of 7 | 6.0 | 0% |
| baselined | plaintext | 7.0 of 7 | 0.2 | 100% |
| baselined | encrypted | 7.0 of 7 | 0.0 | 100% |
| baselined | evasive | 7.0 of 7 | 0.0 | 100% |
| baselined | adaptive | 0.0 of 7 | 0.0 | 0% |
| correlated | plaintext | 7.0 of 7 | 0.4 | 100% |
| correlated | encrypted | 7.0 of 7 | 0.0 | 100% |
| correlated | evasive | 7.0 of 7 | 0.0 | 100% |
| correlated | adaptive | 3.4 of 7 | 0.0 | 100% |

## What the false findings were

| Profile | Kind | Destination | Count |
|---|---|---|---|
| baselined | Password brute force | 10.20.0.6 | 1 |
| correlated | Exfiltration over DNS | fastly-edge.net | 1 |
| correlated | Password brute force | 10.20.0.6 | 1 |
| textbook | Command-and-control beaconing | defender-av.com | 60 |
| textbook | Command-and-control beaconing | office365.com | 33 |
| textbook | Command-and-control beaconing | accountingsoft.com | 20 |
| textbook | Exfiltration to cloud storage | backup.cloudvault.com | 20 |

## Attack-free days (10 days; every finding is false)

| Profile | False findings per day | Days with any |
|---|---|---|
| textbook | 6.7 | 10 of 10 |
| baselined | 0.0 | 0 of 10 |
| correlated | 0.0 | 0 of 10 |
