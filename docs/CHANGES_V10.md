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

## Device-specific attacks (3 December 2026)

Ten attacks that only make sense against one kind of device, each with emulator behaviour,
a detection rule (`intel/rules.py`: `camera_attacks`, `lock_attacks`, `sensor_attacks`),
MITRE ATT&CK / ATT&CK-for-ICS tags, an ML class, an alert setting, report advice and a
simulator scenario (`-s devices`):

| Device | Detection | Emulated behaviour |
|---|---|---|
| Camera | CAMERA_AUTH_BYPASS | CVE-2017-7921 `?auth=` backdoor: user list, configuration file, snapshot |
| Camera | CAMERA_CMD_INJECTION | CVE-2021-36260 `PUT /SDK/webLanguage`; commands run in the fake BusyBox shell, redirected output readable |
| Camera | FIRMWARE_TAMPERING | uploaded image classified as vendor image, ELF or script |
| Camera | CAMERA_SNAPSHOT_THEFT | repeated `snapshot.cgi` / ONVIF grabs |
| Lock | LOCK_PIN_BRUTE | 4-digit PIN on REST keypad, MQTT and `lockctl`; the right PIN unlocks |
| Lock | UNLOCK_REPLAY | retained / Last-Will unlocks and repeated unlocks |
| Lock | LOCK_LOG_TAMPERING | `DELETE /api/v1/logs`, `lockctl log clear`, `rm /var/log/lock.log` really empty the log |
| Sensor | SENSOR_SPOOFING | fake readings through MQTT and `POST /api/readings` |
| Sensor | ALARM_SUPPRESSION | `alarm_enabled=off` and extreme thresholds really silence the alarm |
| Sensor | SENSOR_FLOOD | 100+ publishes to `sensor/#` in 5 minutes |

AI retrained on the same day: 18 new features (device behaviour and what the same IP did within
2 minutes), fresh data from all 21 scenarios with one source address per run
(`tests/gen_training_data.py`; before, Docker had re-used 5 addresses for every run), and a held-out
test (`ml/holdout.py`): **95.9 %** on 439 unseen sessions, 98.2 % in grouped CV (was 87.9 %).

Tests: `tests/test_device_attacks.py` (16 tests, including one that checks harmless use raises
nothing). Full suite after the change: 177 passed, 1 skipped.

### 4 December 2026 – CI, monitoring, narrator accuracy

* GitHub Actions backend job fixed: `requirements-dev.txt` now installs the ML packages and
  fakeredis (`tests/test_ml.py` imports NumPy, so pytest stopped at collection). All three jobs pass.
* Prometheus, Grafana, cAdvisor and Ollama with `llama3.1:8b` running on the lab laptop (GPU);
  Ollama gets internet only while a model is pulled.
* Narrator: llama3.1:8b put invented names next to real ATT&CK IDs (e.g. "T0866 Spear Phishing via
  SMS"). The summary now carries the official names (`techniques`), wrong names are corrected, and a
  report citing an ID that is not in the data falls back to the template. Eight live reports after
  the change: all written by the LLM, 9–15 s each, all names correct.
