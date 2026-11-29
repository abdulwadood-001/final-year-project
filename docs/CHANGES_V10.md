# Changes from v0.7 (70%) to v1.0 – work log

## Days 1-3: defects fixed, with regression tests (`tests/test_v10.py`, `tests/test_firewall.py`)

| Area | v0.7 defect | v1.0 |
|---|---|---|
| Backup | failed `pg_dump` logged as "written", passed verify, pushed old backups out | every step checked, set discarded on failure, pruning only after a verified backup |
| Alerts | MEDIUM that became CRITICAL never alerted; failed delivery suppressed the next alert | escalation is returned by `store()` and alerted once; failed delivery does not suppress |
| Detect now | ran in the API container without internet, so alerts and the daily report were lost | queued in Redis, runs only in the intel container |
| Duplicates | clock-aligned hour buckets stored one attack twice | sliding window (`base_key`, `last_seen`) |
| Secrets | every container got all of `.env` and the database superuser | per-service variables; roles `honeybot_app` and `honeybot_ingest` |
| Shell | `grep '(a+)+$'` froze the honeypot; `sh -c`, `sh x.sh`, `| sh`, `printf`, quoted pipes wrong | bounded grep, nested shells and scripts, real `printf`, exit codes, memory quota |
| SSH | new filesystem per channel, so `wget` + `chmod` + `./x` failed | one machine per connection |
| Limits | no connection limit on Telnet/MQTT/RTSP, unlimited HTTP body, no sample quota | `common/limits.py`, 413 above 10 MB, total quota |
| MQTT | lock events stored as device "sensor"; Will and retained ignored | device per topic; Will and own retained messages work |
| RTSP | PLAY without SETUP; route probes only after login | 455/454 per RFC 2326; probes always logged |
| Campaigns | chained groups with nothing in common shared one ID; ID changed as they grew | leader clustering on bit masks, stable IDs |
| Exports | attacker text could break the PDF and inject spreadsheet formulas | escaped |
| Isolation | a honeypot could reach the Docker host | `HONEYBOT-INPUT` chain |
| Outage | events dropped after about 15 s without database | disk spool, replayed in order; SIGTERM flush |
| ML labels | four detection types became "normal"; labels only from rules | all 17 types mapped; simulator ground truth and Cohen's kappa |
| Emulation | no firmware in header, uniform noise, invented HMI history, 5 s interval | FR-CC-04, FR-IS-01..03, FR-SL-04, FR-HT-03 done |
| Simulator | sent an invalid `SETUP/trackID=0` method | valid RTSP sequence; `camera` and `stream` are separate scenarios |

## How it was tested (22 November 2026)

| Test | Result |
|---|---|
| `pytest` in a Linux container: Python 3.12, pinned versions, PostgreSQL 16, Redis 7.2, YARA | 132 passed |
| `SIM=1 bash tests/stack_check.sh` on the running stack (Docker 29.4, Windows host) | 66 of 66 checks passed |
| Firewall control: rules removed → honeypot reaches 1.1.1.1 and the Docker host; rules on → both time out | passed |
| Database stopped during 6 Telnet logins | 30 rows spooled, all replayed, 6 of 6 logins stored |
| Simulator inside the honeynet | 16 attack types, including MALWARE_FAMILY through YARA |

Not tested yet: a clean image build (the package index was unreachable from containers on that day, so
the test images reuse the dependency layers of v0.7 with identical pinned versions), a native Linux
host, Node/dashboard tests, real Telegram/e-mail delivery, load.

## Days 4–8 (final milestone, 30 November 2026)

Module 8 (XGBoost, Isolation Forest, NumPy LSTM, LLM narrator, ml_api), HTTPS dashboard with
session login, ClamAV, packet capture per session, GreyNoise, Slack, per-protocol/device alert
thresholds, seccomp profile, code-integrity checks with redeploy, firewall heartbeat guard,
management network and Redis ACL users, real H.264 camera video, boot sequence, KPIs, JSON
export, pseudonymised exports and 90-day retention, AI analysis page and dashboard panels.
Defects found and fixed on the way: BusyBox refused empty backup archives; the integrity check
treated mount points as changes; a "disabled" alert channel suppressed later alerts; the first
forecast ran before ml_api was ready; risk reasons showed ratios against zero activity.
Results: `docs/TEST_REPORT.md`, `docs/MODEL_CARD.md`, `docs/REQUIREMENTS_STATUS.md`.
