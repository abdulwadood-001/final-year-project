# HoneyBot-IoT — Test report (v1.0, final)

All results below were produced on the v1.0 code on 29–30 November 2026, on a Windows 11
laptop (Docker Desktop 29.4, WSL 2, 16 GB RAM, RTX 4050) with the full stack running.
Lab traffic only: the public deployment (real internet attackers) needs the supervisor's
approval and is not part of these results.

## 1. Automated tests

| Suite | Where | Result |
|---|---|---|
| Backend (`pytest`, 7 files) | Linux container, Python 3.12, the pinned versions, PostgreSQL 16, Redis 7.2, YARA | **160 passed, 0 failed, 0 skipped** (2 min 17 s) |
| Dashboard unit tests (`vitest`) | Node 22 container | **17 passed** |
| Dashboard type-check (strict TS) and lint | Node 22 container | 0 errors, 0 problems |
| Live stack check (`SIM=1 bash tests/stack_check.sh`) | the running stack | **91 of 92 passed** – the failure was a real finding (see §3) and passed after the script redeployed the container |

What the backend suites cover:
* `test_parsers`, `test_api`, `test_v07`: protocol parsers, fake shell, MITRE,
  API, malware capture, YARA, STIX 2.1 validation, PDF, WebSocket.
* `test_v10`: every defect fixed since v0.7 – 43 of its first 47 tests fail or hang on the
  v0.7 code (checked by running them against it), the rest are safety checks.
* `test_features`: ClamAV protocol, per-session PCAP, GreyNoise, firewall guard, code
  integrity, H.264/RTP packetisation and a real RTSP stream, alert routing, Slack, reboot,
  login/session/lock-out/CSRF/open redirect, KPIs, pseudonymised exports.
* `test_ml`: LSTM gradients checked numerically, Isolation Forest export equal to
  scikit-learn, training → model files → ml_api round trip, narrator prompt-injection
  safety and fallback, risk score, online scoring with PostgreSQL.
* `test_firewall`: firewall script against an emulated iptables (rules, order, repair).

## 2. Network isolation (real packets, `stack_check.sh`)

| From a honeypot to … | Firewall on | Firewall removed (control) |
|---|---|---|
| internet `1.1.1.1:443` | blocked | **reached** |
| external DNS `8.8.8.8:53`, LAN `192.168.1.1` | blocked | – |
| **resolve external name `example.com` (attacker-triggered DNS)** | **blocked (`gaierror`)** | reached |
| resolve internal name `db` | reached | reached |
| the Docker host (listener on the host network) | blocked | **reached** |
| the database (needed) | reached | reached |
| API, ML API, Nginx (management network) | unreachable (no route) | unreachable |

The control run proves the blocked results are caused by the firewall, not by a bad
network. Honeypots refuse to start without a fresh firewall heartbeat.

**DNS egress finding (fixed).** The iptables layer does not stop name resolution: Docker's
embedded resolver (127.0.0.11) forwards external names from the host and never traverses
`DOCKER-USER`, so a honeypot could resolve external names (a DNS-tunnelling/exfiltration
channel) even with the firewall on — and the earlier connect-only tests did not catch it.
Fixed by setting `dns: 127.0.0.1` on the honeypots (external lookups fail, internal container
names still resolve), and `stack_check.sh` now includes the attacker-triggered
`gethostbyname` test above. See [`ISOLATION.md`](ISOLATION.md).

## 3. Security controls

| Control | Test | Result |
|---|---|---|
| Honeypot database role | read events / delete / `COPY … TO PROGRAM` | all denied |
| Honeypot Redis user | update device state / read sessions / `KEYS *` / queue "Detect now" | allowed / denied / denied / denied |
| Anonymous Redis | ping without user | denied |
| Secrets | environment of every honeypot | no password, token, SMTP or dashboard value |
| Read-only, non-root | write to `/app`, `id -u` | denied, uid 10001 |
| seccomp profile | `unshare`, `ptrace` from Python in a honeypot | blocked |
| Code integrity | manifest check in honeypots; `deploy/integrity.sh` | clean. The script also found a container still running an outdated image after a rebuild and **redeployed it** – the intended behaviour |
| Dashboard | HTTP → 301 HTTPS; TLS 1.1 refused; page without session → sign-in; API without session → 401; wrong password → 401; right password → session; cross-site POST → 403; OpenAPI only after sign-in; API port not published | all as expected |
| Login | 60-min sliding idle timeout, HttpOnly/Secure/SameSite=Strict cookie, lock-out after 10 failures, no open redirect | unit tests pass |

## 4. Detection and analysis (simulator inside the honeynet)

* All five protocols store events; **18 detection types** were raised in one run:
  BOTNET_C2, BRUTE_FORCE, CREDENTIAL_COMPROMISE, CREDENTIAL_STUFFING, DENIAL_OF_VIEW,
  ICS_PROCESS_MONITORING, ICS_UNAUTHORIZED_COMMAND, MALWARE_DELIVERY, MALWARE_FAMILY,
  MIRAI_SIGNATURE, ML_ANOMALY, MULTI_PROTOCOL_ATTACK, POST_EXPLOITATION, PROTOCOL_EXPLOIT,
  RECONNAISSANCE, RTSP_ROUTE_ENUM, VIDEO_STREAM_ACCESS, WEB_SCAN.
* YARA identified the Mirai-like test sample; **ClamAV identified the EICAR test file**
  (`FOUND Eicar-Test-Signature`) and raised a CRITICAL detection.
* Three separate SSH exec requests (`echo > /tmp/m`, `chmod`, `/tmp/m`) shared one filesystem.
* A door unlock over MQTT is stored under the smart lock.
* Every session got an AI class (2 335 so far), device risk scores and incident reports exist;
  the packet capture of a session can be downloaded as a valid `.pcap`.
* **Real video:** FFmpeg (PyAV) opened `rtsp://…/cam/realmonitor` and decoded 24 frames of
  640×360 H.264 (Constrained Baseline) in 2.8 s.

## 5. AI evaluation (Module 8)

Full detail, per-class table and confusion matrix: `docs/MODEL_CARD.md`.

Model of 3 December 2026 (64 features, including the device attacks and 2-minute attacker context):

| Test | Sessions | XGBoost accuracy | Macro F1 | Rule engine |
|---|---|---|---|---|
| 5-fold CV grouped by source IP | 1 871 | **98.2 %** | **0.935** | 64.5 % |
| Same, without the rules' features | 1 871 | 98.0 % | 0.934 | – |
| **Held-out runs, never seen in training** (149 IPs) | 439 | **95.9 %** | **0.854** | 56.7 % |

The previous model (29 November) scored 87.9 % in CV. Its training data had a flaw found on
3 December: Docker gave all runs the same few addresses, so per-attacker context could not be
used. The generator now gives every run its own address (`tests/gen_training_data.py`). Weakest
class: *normal* (8 held-out sessions, F1 0.31) – a single banner grab looks like a scan probe.

Classifier latency 2.7–3.1 ms per session in a batch, 6.6 ms for a single session through the ML API
(re-measured 3 December 2026; target < 100 ms). LSTM forecaster: MAE 46.5 vs 50.5
events/h for "same as last hour" on held-out synthetic series; on the only three real lab
series it is worse (4.1 vs 2.6) – too little real data yet (scope LI-6).

**Threat narrator (NFR-P-03, report < 30 s).** Llama 3.1 8B through Ollama 0.12.6 on the
laptop's RTX 4050 (93 % of the model on the GPU), 30 November 2026, five random lab sessions
with more than two commands plus one daily briefing:

| Report | Time | Source |
|---|---|---|
| Incident reports (5) | 10.6 / 13.3 / 13.4 / 14.3 / 16.3 s – mean 13.6 s | `llm:llama3.1:8b` |
| Daily briefing | 15.0 s | `llm:llama3.1:8b` |

All within 30 s. The cold load of the model takes about 3 minutes (184 s), longer than the
budget, so the engine loads it once at start-up and Ollama keeps it in memory
(`OLLAMA_KEEP_ALIVE=-1`); until it is loaded, reports use the template. Quality note: the
reports read well, but the model sometimes attaches a wrong reason to a correct ATT&CK ID
(e.g. described T1082 *System Information Discovery* as an SSH exploit), so the MITRE list
shown next to each report comes from the rules, not from the LLM.

## 6. Performance (NFR-P-01, -02, -04, -05)

**60 concurrent attacker sessions** from 6 source IPs (10 each), all five protocols, 3 rounds:

| Protocol | Operations | Errors | p50 | p95 | single-session p50 |
|---|---|---|---|---|---|
| SSH (login + 3 commands) | 36 | 0 | 0.53 s | 0.58 s | 0.25 s |
| Telnet (login + 3 commands) | 36 | 0 | 0.12 s | 0.17 s | 0.04 s |
| HTTP (3 requests) | 36 | 0 | 0.08 s | 0.11 s | 0.03 s |
| MQTT (connect, subscribe, publish) | 36 | 0 | 0.03 s | 0.07 s | 0.01 s |
| RTSP (DESCRIBE with auth) | 36 | 0 | 0.01 s | 0.02 s | 0.01 s |

No errors and every answer within 0.6 s. Latency does rise under load (about 2× for SSH, the
most CPU-heavy protocol in a container limited to 0.75 CPU); the SRS wording "no measurable
latency increase" is therefore met only in the sense that the increase stays far below what
an attacker could notice. The same test from **one** IP is stopped by the per-IP limit
(20 SSH connections) by design.

| Latency | Measured | Target |
|---|---|---|
| Event → dashboard WebSocket | p50 1.2 ms, max 25 ms | < 2 s |
| Dashboard API endpoints (13) | worst median 29 ms | < 1 s |

**Packet capture at 100 Mbit/s (NFR-P-04)** – `tests/pcap_stress.sh`: a capture identical to the
pcap service (same image, 0.5 CPU, 128 MB, same tcpdump options) on the honeynet bridge while
two test containers exchange paced traffic for 45 s:

| Traffic | Sent | Captured | Dropped by kernel |
|---|---|---|---|
| TCP stream, 1400-byte writes, 100.0 Mbit/s | 562.5 MB | 516 907 packets (605 MB file) | **0** |
| UDP 512-byte packets, 100.0 Mbit/s (≈ 24 400 packets/s) | 1 098 608 packets | 1 098 608 packets (626 MB file) | **0** |


## 4a. Device-specific attacks (3 December 2026, clean rebuild)

All images were rebuilt after Docker lost its data; the database started empty. The simulator ran
all 21 scenarios (`-s all -s devices`) inside the honeynet.

* **All 10 device detections raised** with device, severity and MITRE tags: CAMERA_AUTH_BYPASS,
  CAMERA_CMD_INJECTION, FIRMWARE_TAMPERING (CRITICAL), CAMERA_SNAPSHOT_THEFT (MEDIUM, 13 images),
  LOCK_PIN_BRUTE (CRITICAL, PIN found), UNLOCK_REPLAY (repeated and retained unlock),
  LOCK_LOG_TAMPERING (SSH and REST), SENSOR_SPOOFING, ALARM_SUPPRESSION (CRITICAL: alarms off,
  thresholds 999 °C / 5000 kPa), SENSOR_FLOOD (160 messages). 28 detection types in one run.
* The camera returned `uid=0(root)` for the injected `id`, the CVE-2017-7921 backdoor gave out the
  user list and the 16 KB configuration file, and PIN 1234 opened the lock – the emulation answers
  like the real devices.
* **AI on this run, against the simulator's ground truth:** 37 of 47 sessions correct (78.7 %),
  rule labels 13 of 47 (27.7 %). The model was trained before the device attacks existed.
* Dashboard API after sign-in: all 10 device types on the Detections page, their techniques on the
  MITRE page. `tests/stack_check.sh`: **76 of 76 passed**. `pytest`: **177 passed, 1 skipped**.
* Found on the way: the camera injection handler lost the request body behind the logging
  middleware (fixed, regression test added); a late-finishing image build had packaged older code
  (the engine had no device rules) – rebuilt and re-checked.

## 7. Reliability

| Check | Result |
|---|---|
| Database stopped while 6 Telnet logins happened | 30 rows written to the spool, all replayed, 6 of 6 logins stored |
| `/api/health` with the database down | answers `db: false` (was HTTP 500) |
| Backup with a failing database dump | reported as failed, older backups kept |
| Backup once / verify / tampered dump | written / OK / detected |
| Nginx after the API container was recreated | keeps working (re-resolves the API) |
| Reboot of the PC | Docker starts every container; honeypots wait for the firewall |

## 8. Not tested (needs the deployment or people)

* Real internet traffic, the two-week AI baseline (FR-AI-07) and 99 % uptime (NFR-R-01):
  need the approved public server.
* Slack and e-mail delivery with real accounts: code paths tested with mocks; in the
  lab every channel is recorded as `disabled`.
* Usability with users (NFR-U-02): protocol and SUS form in `docs/USABILITY_TEST.md`.
* PCAP at 100 Mbit/s (NFR-P-04): the capture runs on the bridge; throughput was not stress-tested.
