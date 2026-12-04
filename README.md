# HoneyBot-IoT — High-Interaction Multi-Protocol IoT Honeypot with AI Threat Analysis

**COMSATS University Islamabad — BS Cyber Security Final Year Project (v1.0, final)**
Abdul Wadood (CIIT/SP23-BCT-001/ISB) · Abdul Rahman (CIIT/SP23-BCT-003/ISB)

Three emulated IoT devices (CCTV camera, smart lock, industrial sensor) over five protocols
(SSH, Telnet, HTTP/HTTPS, MQTT, RTSP with real H.264 video), one shared state per device,
a unified event store, rule-based detection with MITRE ATT&CK, malware capture with YARA
and ClamAV, packet capture per session, GreyNoise reputation, STIX 2.1, PDF reports, alerts
on Slack/e-mail, and **Module 8 AI**: an XGBoost attack classifier, an Isolation
Forest novelty detector, an LSTM risk forecaster and an LLM threat narrator — shown on a
React SOC dashboard behind HTTPS and a session login, in an isolated, hardened Docker stack.

| Document | Content |
|---|---|
| `docs/USER_MANUAL.md` | install, operate, use the dashboard |
| `docs/ARCHITECTURE.md` | design, networks, data flow |
| `docs/API.md` | every endpoint (generated from OpenAPI) |
| `docs/MODEL_CARD.md` | AI models, data, evaluation, limitations (generated from the evaluation) |
| `docs/TEST_REPORT.md` | test results of v1.0 |
| `docs/CHANGES_V10.md` | what changed from v0.7, defect by defect |
| `docs/ADDING_A_DEVICE.md` | how to add a new device type |
| `docs/ATTACK_COVERAGE.md` | every attack vector and a live detection run (scan, DoS/DDoS, device attacks) |
| `docs/MITRE_MAPPING.md` | how observed behaviour maps to MITRE ATT&CK tactics/techniques |
| `docs/ISOLATION.md` | outbound isolation guarantees, DNS egress control, how it is tested |
| `docs/USABILITY_TEST.md` | the usability test protocol (SUS) |
| `docs/DEPLOY_VPS.md` | deploying on an internet-facing server (`deploy/vps/setup.sh`) |
| `docs/DEMO_SCRIPT.md` | script for the demo video |
| `ml/label_tool.py` | hand-labelling real sessions, Cohen's kappa, `hand_labels.csv` |

---

## What attackers see

| Device | Protocols (host port) | What attackers get |
|---|---|---|
| CCTV camera (IPC-HFW2431S) | RTSP 554, HTTP 8080 / HTTPS 8443 | web panel with login, **live view of four channels each playing its own camera video in the browser** (Front Door, Parking Lot, Loading Bay, Warehouse) and firmware upload; RTSP Basic/Digest auth and a **real H.264 stream** of the channel asked for (`?channel=1..4`, TCP-interleaved RTP). Watching on either is logged as VIDEO_STREAM_ACCESS with the channel |
| Smart lock (SL-200) | SSH 2222, HTTP REST 8081, MQTT 1883 | Dropbear-style shell with `lockctl`; token REST API; `lock/cmd` topic. Unlocking on one protocol is visible on all |
| Industrial sensor (ISN-4000) | Telnet 2323, MQTT 1883, HTTP HMI 8082 | BusyBox shell with `sensorctl`; live telemetry with Gaussian noise; writable alarm thresholds |

### Device-specific attacks

Each device can be attacked the way the real product is attacked, and each attack has its own
detection rule, MITRE tags, alert setting and simulator scenario (`-s devices` runs all ten).

| Device | Attack | How the honeypot reacts | Detection |
|---|---|---|---|
| Camera | Auth bypass, CVE-2017-7921 (`?auth=YWRtaW46MTEK`) | returns the user list, the config file and snapshots without a login | CAMERA_AUTH_BYPASS (CRITICAL when config or users are taken) |
| Camera | Command injection, CVE-2021-36260 (`PUT /SDK/webLanguage`, `$(cmd)`) | runs the command in the fake BusyBox shell, answers 500 like unpatched firmware, output redirected to `webLib/x` can be fetched | CAMERA_CMD_INJECTION (CRITICAL) |
| Camera | Firmware tampering (`/upgrade`) | stores the image; an ELF or a shell script instead of a vendor image is flagged | FIRMWARE_TAMPERING (CRITICAL for ELF/script) |
| Camera | Snapshot theft (`snapshot.cgi`, ONVIF) | serves the current frame and counts the grabs | CAMERA_SNAPSHOT_THEFT (5+/10 min MEDIUM, 30+ HIGH) |
| Smart lock | PIN brute force (REST keypad, MQTT `unlock:<pin>`, `lockctl unlock <pin>`) | 4-digit PIN; wrong PINs refused, the right one really unlocks | LOCK_PIN_BRUTE (HIGH, CRITICAL once a PIN works) |
| Smart lock | Unlock replay (retained / Last-Will `unlock`, repeated unlocks) | the lock opens again on every replay | UNLOCK_REPLAY |
| Smart lock | Access-log tampering (`DELETE /api/v1/logs`, `lockctl log clear`, `rm /var/log/lock.log`) | the access log is really emptied | LOCK_LOG_TAMPERING |
| Sensor | Reading spoofing (MQTT `sensor/temperature`, `POST /api/readings`) | the HMI shows the fake values | SENSOR_SPOOFING |
| Sensor | Alarm suppression (`alarm_enabled=off`, thresholds 999 / -50) | the alarm really stops being raised | ALARM_SUPPRESSION (CRITICAL) |
| Sensor | Telemetry flood (100+ publishes to `sensor/#` in 5 min) | broker keeps accepting | SENSOR_FLOOD (CRITICAL at 1000+) |

The shell runs `sh -c`, scripts, pipes and redirects; `wget`/`curl`/`tftp` URLs are recorded
but **never fetched**; dropped and uploaded files are quarantined, hashed and scanned,
**never executed**. `reboot` really takes the device away for 45 s on every protocol.

## What happens with the data

Every interaction is one row in `events`. Every 30 s the intelligence engine:
1. scans new samples with **YARA** and **ClamAV**;
2. runs 27 time-windowed **detection rules** (17 general + 10 device-specific) tagged with MITRE ATT&CK (Enterprise + ICS);
3. **classifies** every finished session with XGBoost (6 classes) and scores its **novelty**
   (Isolation Forest) – unusual sessions raise `ML_ANOMALY`;
4. correlates attackers across protocols: GeoIP, **GreyNoise** reputation, credential-reuse
   campaigns, IOCs, threat score;
5. once an hour forecasts each device's next 6 h with the **LSTM** and gives a 0–100 **risk
   score** with reasons;
6. writes **incident reports** for HIGH/CRITICAL sessions and a daily briefing (local LLM via
   Ollama, template fallback);
7. sends **alerts** (Slack, e-mail) with per type/protocol/device thresholds,
   de-duplication and escalation.

**AI results** (labels independent of the rules): **95.9 % accuracy on held-out attack runs the
model never saw** (439 sessions, 149 source IPs; rule engine 56.7 %); 98.2 % in 5-fold CV grouped by
attacker IP (macro F1 0.935); about 3 ms per session. See `docs/MODEL_CARD.md`.

## Quick start

```bash
python3 deploy/make-env.py        # .env with random passwords
nano .env                          # DASHBOARD_PASSWORD; optional Slack / SMTP / GreyNoise key
docker compose up -d --build
docker compose ps                  # everything Up; db-init and auth-init Exited (0)
```

Open **https://localhost/** and sign in (`DASHBOARD_USER` / `DASHBOARD_PASSWORD`).
Then train the AI on lab traffic and check everything:

```bash
RUNS=60 PAR=8 bash tests/gen_training_data.sh        # labelled attack traffic (lab only)
docker compose --profile train run --rm ml-train     # train + evaluate → ml/models/
docker compose restart ml_api
SIM=1 bash tests/stack_check.sh                      # 90+ live checks
```

Optional: `docker compose --profile monitoring up -d` (Prometheus/Grafana on 127.0.0.1),
`docker compose --profile llm up -d ollama` (local language model, see the user manual).

## Security design

* **Isolation:** the firewall service drops every connection a honeypot opens (internet, LAN,
  and the Docker host itself); honeypots refuse to run without a fresh firewall heartbeat.
  The packet capture proves it per session.
* **Networks:** honeypots see only the honeynet and the data stores. API, ML, dashboard and
  backup live on a separate internal network the honeypots cannot reach.
* **Least privilege:** honeypots get no secrets; their database role can only insert evidence;
  their Redis user can only touch device state. Non-root, `cap_drop: ALL`, read-only root
  file system, CPU/memory limits, a seccomp profile without 42 risky system calls, and a
  code-integrity manifest checked at start and hourly (`deploy/integrity.sh` redeploys).
* **Dashboard:** HTTPS only (TLS 1.2+), session login with 60-minute idle timeout, login
  lock-out, CSRF protection, strict CSP; the API is never published.
* **Privacy:** exports pseudonymise attacker IPs; data older than 90 days is deleted.
* **Passive:** nothing an attacker sends is ever executed or fetched.

> Research tool for a controlled environment (scope LI-11). Get supervisor approval before
> exposing it to the internet, and handle captured samples according to PECA 2016.

## Repository layout

```
common/      db (logging, outage spool) · state · fakeshell · capture · limits · guard · integrity · privacy
*_honeypot/  ssh · telnet · http · mqtt · rtsp (+ video.py, media/ clips for channels 1–4 as .h264 for RTSP and .mp4 for the web live view, made by make_clip.py / make_mp4.py) · device_state
intel/       engine · rules · mitre · correlate · geo · yara_scan · clamav · reputation · pcap · stix · report
ml/          features · ground_truth · train · model · lstm · service (ml_api) · scoring · narrator · model_card
alerts/      notifier · alerts.yaml          api/   api · auth
dashboard/   React + TypeScript SPA          nginx/ HTTPS gateway
deploy/      firewall · db-init · auth_init · backup · pcap · integrity · seccomp/ · make-env · get_geoip
monitoring/  Prometheus · Grafana            tests/ pytest suites · stack_check · simulator · load/latency
```

## Tests

```bash
pip install -r requirements-dev.txt -r requirements-ml.txt
OPENBLAS_NUM_THREADS=2 pytest -q              # DB-backed tests skip without PostgreSQL
cd dashboard && npm ci && npm test && npm run build
SIM=1 bash tests/stack_check.sh               # on the running stack
```

Results: `docs/TEST_REPORT.md`.
