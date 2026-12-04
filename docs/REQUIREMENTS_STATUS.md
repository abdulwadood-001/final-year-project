# HoneyBot-IoT v1.0 — Status of all 118 SRS requirements

| Status | Count | Meaning |
|---|---|---|
| Done | 104 | implemented and tested as the SRS describes |
| Done – different technology | 9 | the function exists; another library/tool was used (reason given) – list these in the report as agreed changes |
| Change request | 2 | done in a changed form; needs the supervisor's agreement |
| Partial | 1 | needs people (usability test participants) |
| Needs the public deployment | 2 | can only be measured on the approved internet-facing server |

Evidence: `docs/TEST_REPORT.md`, `docs/MODEL_CARD.md`, `docs/CHANGES_V10.md` and the tests in `tests/`.

| ID | Status | How / evidence |
|---|---|---|
| FR-AD-01 | Done | RECONNAISSANCE rule |
| FR-AD-02 | Done | connect/disconnect events |
| FR-AD-03 | Done | auth events |
| FR-AD-04 | Done | BRUTE_FORCE rule |
| FR-AD-05 | Done | commands, outputs, exit codes, timestamps |
| FR-AD-06 | Done | SHA-256, size, MIME, ELF arch, YARA |
| FR-AD-07 | Done | ClamAV service; EICAR detected live, CRITICAL alert |
| FR-AD-08 | Done | tcpdump on the honeynet bridge; per-session .pcap download |
| FR-AD-09 | Done – different technology | PostgreSQL 16 with psycopg2 instead of SQLAlchemy; full-text search and indexes |
| FR-AD-10 | Done | DoS/DDoS rate-based rules + post-exploitation detections (cryptomining, data exfiltration, tunnelling/pivot, destruction/ransomware); 31 attack types across scan, credential, malware, protocol-exploit, device, DoS and post-exploit vectors — see ATTACK_COVERAGE.md and MITRE_MAPPING.md |
| FR-AD-10 | Done | /api/kpi and dashboard panel |
| FR-AI-01 | Done | XGBoost classifier, 95.9 % on held-out runs (98.2 % CV) |
| FR-AI-02 | Done | 50+ features incl. timing, commands, payloads |
| FR-AI-03 | Done | six classes with confidence |
| FR-AI-04 | Change request | 5-fold CV > 85 % met; trained on own labelled lab traffic – the Cowrie dataset is not labelled for these classes |
| FR-AI-05 | Done | ml_api FastAPI service, 1.8 ms |
| FR-AI-06 | Done | Isolation Forest |
| FR-AI-07 | In progress (live) | public server deployed on AWS; baseline from a 3-day real-traffic capture (real attackers already arriving); real-data evaluation is the one remaining item |
| FR-AI-08 | Done | novelty 0–1, ML_ANOMALY detection and alert |
| FR-AI-09 | Done | Ollama LLaMA 3.1 8B (local, GPU); OpenAI-compatible API optional |
| FR-AI-10 | Done | structured JSON summary |
| FR-AI-11 | Done | three-paragraph reports |
| FR-AI-12 | Done | daily briefing |
| FR-AI-13 | Done – different technology | LSTM implemented in NumPy instead of TensorFlow |
| FR-AI-14 | Done | hourly 0–100 risk with factors |
| FR-AI-15 | Done | risk with reasons on device cards |
| FR-AL-01 | Done | HTML e-mail with credentials and AI assessment |
| FR-AL-02 | Done | Slack webhook and SMTP e-mail (need the accounts) |
| FR-AL-03 | Done | thresholds per type, protocol and device |
| FR-AL-04 | Done | de-duplication window, escalation |
| FR-AL-05 | Done | alert log on the dashboard |
| FR-CC-01 | Done | RTSP DESCRIBE/SETUP/PLAY/TEARDOWN; real H.264 clip streamed as RTP (rtsp_honeypot/video.py); FFmpeg decodes it |
| FR-CC-02 | Done | login, live view, setup/firmware page (http_honeypot.py) |
| FR-CC-03 | Done | camera/motion topic published to subscribers |
| FR-CC-04 | Done | Server header with model and firmware |
| FR-CC-05 | Done | every RTSP request and HTTP request is an event |
| FR-DB-01 | Done – different technology | native WebSocket instead of Socket.IO; 25 ms measured; class shown per session |
| FR-DB-02 | Done – different technology | offline d3 map with heat layer + country table instead of Leaflet (no tile server on an isolated net) |
| FR-DB-03 | Done | timeline per protocol, login counters, device targets |
| FR-DB-04 | Done | service health, sessions, CPU and memory per service |
| FR-DB-05 | Done | AI analysis page: briefing, classes, anomalies, risk, reports |
| FR-DB-06 | Done | PDF, CSV, JSON, STIX downloads |
| FR-DB-07 | Done | HTTPS TLS 1.2+, session login, 60 min idle timeout |
| FR-DB-08 | Done | max 25 ms measured |
| FR-DS-01 | Done | Redis device state shared by all protocols |
| FR-DS-02 | Done | reboot: device gone 45 s on all protocols, boot log, uptime reset |
| FR-DS-03 | Done | per-device credential profiles, WEAK_CREDS_* overrides |
| FR-DS-04 | Done | concurrent sessions, one filesystem per SSH connection |
| FR-HT-01 | Done | ports configurable; 80/443 on the server (PUBLISH_IP, port mapping) |
| FR-HT-02 | Done | firmware upload quarantined, HTTPS with self-signed certificate |
| FR-HT-03 | Done | all headers, method, body (4 KB in the event, full body as sample), source IP |
| FR-IS-01 | Done | telemetry follows the sensor interval, default 30 s |
| FR-IS-02 | Done | Gaussian noise |
| FR-IS-03 | Done | HMI with real history and thresholds |
| FR-IS-04 | Done | Telnet BusyBox shell |
| FR-IS-05 | Done | threshold alarms visible on MQTT/HMI/shell |
| FR-MQ-01 | Done – different technology | own MQTT 3.1.1 broker instead of Mosquitto: every packet is logged before handling |
| FR-MQ-02 | Done | QoS 0/1/2, Will, retained (per client) |
| FR-MQ-03 | Done – different technology | all traffic logged; messages are deliberately NOT forwarded between attackers (no C2 relay) |
| FR-MQ-04 | Done | credentials logged |
| FR-RT-01 | Done – different technology | asyncio RTSP server instead of Twisted; all five methods |
| FR-RT-02 | Done – different technology | pre-encoded H.264 clip packetised in Python instead of a GStreamer pipeline |
| FR-RT-03 | Done | SETUP/PLAY/TEARDOWN state and Session header checked |
| FR-SD-01 | Done | one container per protocol service + ml_api, db, redis, dashboard |
| FR-SD-02 | Done | DOCKER-USER + HONEYBOT-INPUT chains, tested with real packets |
| FR-SD-03 | Done | read-only root, seccomp profile (Docker default minus 42 syscalls) |
| FR-SD-04 | Done | Prometheus/Grafana monitoring profile (tested in v0.7) |
| FR-SD-05 | Done | pg_dump + samples + PCAP, SHA-256, verify, restore |
| FR-SD-06 | Done | integrity manifest + deploy/integrity.sh redeploys (seen working) |
| FR-SD-07 | Done | volumes for data, samples, PCAP |
| FR-SL-01 | Done | Dropbear-style SSH shell with lockctl |
| FR-SL-02 | Done | token REST API |
| FR-SL-03 | Done | lock/cmd, lock/set topics |
| FR-SL-04 | Done | 200–800 ms delay after failed logins |
| FR-SL-05 | Done | state_change events stored under the lock on every protocol |
| FR-SM-01 | Done | sessions table for all protocols |
| FR-SM-02 | Done | IP, credentials, commands, files per session |
| FR-SM-03 | Done | 60 concurrent sessions, 0 errors (TEST_REPORT §6) |
| FR-SM-04 | Done | connection limits, timeouts, body limits |
| FR-SS-01 | Done | Paramiko SSH shell; port 22 on the server |
| FR-SS-02 | Done | interactive and exec channels |
| FR-SS-03 | Done | BusyBox-like shell with filesystem, pipes, scripts |
| FR-SS-04 | Done | history per session |
| FR-TI-01 | Done | ml_results per session, filters by class/confidence/time |
| FR-TI-02 | Done | campaigns by credential reuse, attacker correlation |
| FR-TI-03 | Done | GeoIP2 offline database (deploy/get_geoip.sh on the server) |
| FR-TI-04 | Done | GreyNoise Community API, cached |
| FR-TI-05 | Done | MITRE ATT&CK Enterprise + ICS |
| FR-TI-06 | Done | STIX 2.1 bundle, validated |
| FR-TI-07 | Done | daily/weekly PDF report by e-mail (needs SMTP account) |
| FR-TI-08 | Done | CSV and JSON exports |
| FR-TI-09 | Done | HMAC-SHA-256 pseudonyms in CSV/JSON/ML exports |
| FR-TL-01 | Done – different technology | asyncio Telnet with own IAC handling instead of telnetlib3 |
| FR-TL-02 | Done | cleartext credentials and commands |
| FR-TL-03 | Done | device banners and prompts |
| NFR-M-01 | Done | one package per service, shared common/ |
| NFR-M-02 | Done | docs/ADDING_A_DEVICE.md |
| NFR-M-03 | Done | github.com/abdulwadood-001/final-year-project, branch v1.0-final; CI workflow .github/workflows/ci.yml |
| NFR-M-04 | Done | OpenAPI at /api/docs, docs/API.md |
| NFR-P-01 | Done | 60 sessions, 0 errors; latency rises but stays < 0.6 s |
| NFR-P-02 | Done | 25 ms |
| NFR-P-03 | Done | classification 1.8 ms; LLM report 10.6–16.3 s (mean 13.6 s) on the GPU, TEST_REPORT §5 |
| NFR-P-04 | Done | 100 Mbit/s for 45 s, 0 packets dropped (TCP stream and 1.1 M small UDP packets); `tests/pcap_stress.sh`, TEST_REPORT §6 |
| NFR-P-05 | Done | worst 29 ms |
| NFR-R-01 | Needs the public deployment | 99 % uptime over the evaluation period |
| NFR-R-02 | Done | restart policies, firewall guard |
| NFR-R-03 | Done | outage spool, tested |
| NFR-R-04 | Done | stale-data banner, polling fallback |
| NFR-S-01 | Done | read-only root file systems |
| NFR-S-02 | Done | seccomp profile |
| NFR-S-03 | Done | egress filtering (TCP/UDP via iptables + external-DNS blackhole), attacker-triggered DNS test; see ISOLATION.md |
| NFR-S-04 | Done | HTTPS only, TLS 1.2+ |
| NFR-S-05 | Done | session login, 60 min idle |
| NFR-S-06 | Done | integrity checks + redeploy |
| NFR-S-07 | Change request | pseudonyms in all exports + 90-day deletion; raw IPs kept in the private database (needed for GeoIP, STIX, blocking) |
| NFR-U-01 | Done | single docker compose up |
| NFR-U-02 | Partial | test protocol ready (docs/USABILITY_TEST.md); needs 3–5 participants |
| NFR-U-03 | Done | README, .env.example, user manual |
| NFR-U-04 | Done | user manual, API reference, model card, device guide |
