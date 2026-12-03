# HoneyBot-IoT v1.0 — User manual and deployment guide

For the **system administrator** (install, run, maintain) and the **SOC analyst** (use the
dashboard). Technical background: `docs/ARCHITECTURE.md`. API reference: `docs/API.md`.

---

## Part A — Administrator

### A1. Requirements

* Linux host (Ubuntu 24.04 LTS recommended) or Windows 10/11 with Docker Desktop (lab only)
* Docker Engine 26+ with the Compose plugin, rootful (the isolation firewall needs iptables)
* 4 CPU cores, 8 GB RAM (ClamAV alone needs about 1.5 GB), 30 GB disk;
  +8 GB disk and a GPU with 6 GB for the optional local language model
* Supervisor approval before the honeypot ports face the internet (SRS §7.3)

### A2. First start

```bash
python3 deploy/make-env.py        # .env with random passwords for database, Redis, export salt
nano .env                          # set DASHBOARD_PASSWORD (≥ 10 characters); optional: Telegram, Slack, SMTP
docker compose up -d --build       # 19 services; the first ClamAV start downloads signatures (5 min)
docker compose ps                  # all "Up"; db-init and auth-init "Exited (0)"
```

Open **https://localhost/** (or the server name). The certificate is self-signed: accept it
once, or put a real certificate as `tls.crt`/`tls.key` into the `nginx_auth` volume.
Sign in with `DASHBOARD_USER` / `DASHBOARD_PASSWORD`. Without a password in `.env`, one was
generated: `docker compose logs auth-init`.

### A3. Exposing the honeypots (only with approval)

`.env` controls who can reach what:

| Setting | Lab (default) | Internet deployment |
|---|---|---|
| `PUBLISH_IP` | `127.0.0.1` | `0.0.0.0` |
| `DASHBOARD_IP` | `127.0.0.1` | keep `127.0.0.1`; reach it with `ssh -L 8443:127.0.0.1:443 server` or a VPN |
| `MQTT_PUBLISH_PORT` | `1883` (`11883` if a real broker runs) | `1883` |
| `GEO_DEMO_MODE` | `true` (lab IPs get demo locations) | `false`, and run `deploy/get_geoip.sh` |

For the standard ports 22/23/80/443 change the left side of the port mappings in
`docker-compose.yml` and move the server's own SSH to another port first.

### A4. Isolation — check it after every change

```bash
docker compose exec firewall firewall.sh status     # tagged rules in DOCKER-USER and HONEYBOT-INPUT
SIM=1 bash tests/stack_check.sh                     # 90+ live checks incl. real outbound-drop tests
```

Honeypots run only while the firewall heartbeat is fresh; if the firewall stops, they stop.

### A5. Daily operation

| Task | Command |
|---|---|
| Status | `docker compose ps` · dashboard → Devices |
| Logs of one service | `docker compose logs -f ssh_honeypot` |
| Backup now / verify / restore | `docker compose run --rm backup once` · `verify` · `restore <stamp>` |
| Integrity check + redeploy | `bash deploy/integrity.sh` (cron: every 15 min) |
| Monitoring | `docker compose --profile monitoring up -d` → Grafana http://127.0.0.1:3000 |
| Local LLM narrator | `docker compose --profile llm up -d ollama` · Ollama has no internet, so connect it only for the download: `docker network connect honeybot100_egress honeybot100_ollama` · `docker compose exec ollama ollama pull llama3.1:8b` · `docker network disconnect honeybot100_egress honeybot100_ollama` · `OLLAMA_URL=http://ollama:11434` in `.env` · `docker compose up -d intel`. Needs an NVIDIA GPU with ≥ 6 GB for reports under 30 s; the first load takes ~3 min, then the model stays in memory |
| Retrain the AI | `RUNS=60 bash tests/gen_training_data.sh` (lab) · `docker compose --profile train run --rm ml-train` · `docker compose restart ml_api` · `python3 -m ml.model_card` |
| Update code | `git pull && docker compose up -d --build` |
| Stop (data kept) | `docker compose down` · delete everything incl. data: `docker compose down -v` |

Data older than `RETENTION_DAYS` (90) is deleted automatically every day (SRS §7.1).

### A6. Alerts

* Telegram: `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` · Slack: `SLACK_WEBHOOK_URL` ·
  e-mail: `SMTP_*`, `ALERT_EMAIL_TO`. Restart: `docker compose up -d intel`.
* Thresholds in `alerts/alerts.yaml`: global, per attack type, per protocol, per device.
* Every decision (sent, suppressed, failed, disabled) appears under Reports & Alerts.

### A7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Honeypots restart every few seconds | firewall not healthy: `docker compose logs firewall` (rootless Docker is not supported) |
| Dashboard shows 502 | API restarting; wait 15 s (Nginx re-resolves the API automatically) |
| "Sign-in is unavailable" | Redis down: `docker compose up -d redis` |
| AI page says "not trained" | run the training job (A5) |
| ClamAV "unhealthy" in the first minutes | signature download; wait up to 5 min |
| Windows: Docker Desktop crashes at start | stale socket files: `powershell -File C:\Projects\start-docker.ps1`; never choose "Reset to factory defaults" |

---

## Part B — SOC analyst

### B1. Pages

| Page | Use it to … |
|---|---|
| **Overview** | see live counters, the attack timeline, map and countries, engagement KPIs, the live feed; *Detect now* runs an analysis pass |
| **Attackers** | rank sources by threat score; open one for its full history, credentials, campaign and GreyNoise reputation |
| **Detections** | filter rule and AI detections by severity and type; MITRE ATT&CK IDs per detection |
| **Devices** | the state of the camera, lock and sensor (shared by all protocols), service health, CPU/memory and the AI risk for the next 6 h |
| **Sessions** | every connection; open one for the replay (what the attacker typed and saw), the AI class, the incident report and the **.pcap download** |
| **Malware** | captured files with SHA-256, CPU architecture, YARA family and ClamAV verdict (files are never executed or downloadable) |
| **IOCs & MITRE** | indicators with sighting counts, STIX 2.1 download, technique coverage |
| **AI analysis** | daily briefing, sessions per class, the most unusual sessions, device risk with reasons, model accuracy |
| **Reports & Alerts** | PDF/CSV/JSON/STIX/ML-dataset downloads and the alert log |

**Device-specific detections.** Ten types name the device and what was done to it:
CAMERA_AUTH_BYPASS, CAMERA_CMD_INJECTION, FIRMWARE_TAMPERING, CAMERA_SNAPSHOT_THEFT (camera);
LOCK_PIN_BRUTE, UNLOCK_REPLAY, LOCK_LOG_TAMPERING (lock); SENSOR_SPOOFING, ALARM_SUPPRESSION,
SENSOR_FLOOD (sensor). Filter the Detections page by one of them; the details say what was taken
or changed (for example the PIN that worked, or the threshold the alarm was pushed to). To see
them all, run `docker compose --profile sim run --rm attacker --confirm-own-honeypot -s devices`.

The search box finds commands, payloads, IPs and credentials. Sessions end after 60 minutes
without activity; *Sign out* is at the bottom of the menu.

### B2. Reading the AI results

* **Class + confidence**: what kind of attack the model thinks a session is. Below 60 %
  confidence, read the session yourself.
* **Novelty ≥ threshold** (AI page): unlike anything in the training data — the best candidates
  for new tools or zero-day behaviour. Such sessions also raise an `ML_ANOMALY` detection.
* **Model ≠ rules**: the classifier and the rule engine disagree — worth a look.
* **Incident reports** say whether a language model or the template wrote them. They describe
  the evidence; they are not proof.

### B3. Sharing intelligence safely

* CSV/JSON/ML exports replace attacker IPs with pseudonyms (`ip-…`); add `raw_ips=true` to the
  URL only for incident response inside the team.
* STIX contains real indicators on purpose (a SIEM must be able to block them).
* Do not publish raw IPs or credentials outside the report; captured samples are legal
  evidence under PECA 2016.
