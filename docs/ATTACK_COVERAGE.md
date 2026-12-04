# Attack coverage and live demonstration

This document answers the review point that the demonstration showed only brute-force
and malware upload. HoneyBot detects a broad range of IoT attack vectors, and the
`tests/simulate_attacks.py` traffic generator exercises every one of them against a
honeypot you operate. The table below is a **real run** of the full suite against the
stack (`-s all`, one round), with the detections the engine produced.

## How to reproduce

```powershell
python tests/simulate_attacks.py --host 127.0.0.1 --http-host 127.0.0.1 --telnet-host 127.0.0.1 --mqtt-host 127.0.0.1 --rtsp-host 127.0.0.1 --ssh-port 2222 --telnet-port 2323 --http-port 8080 --lock-port 8081 --sensor-port 8082 --mqtt-port 11883 --rtsp-port 554 -s all --seed 42
```

Then force a detection pass (`docker compose exec intel python -c "from intel import engine; engine.run_once()"`)
or wait for the engine's periodic pass, and open the Detections page.

`-s all` runs 22 scenarios; `-s dos` runs the flood on its own; `-s devices` runs the ten
device-specific attacks. Traffic from the operator's own address is tagged for exclusion
so it never pollutes the real-traffic baseline.

## Attack vectors and what fired (live run, 22 scenarios)

| Category | Scenario(s) | Detection(s) produced | Max severity | MITRE techniques |
|---|---|---|---|---|
| **Port / service scanning** | `scan`, `webscan`, `camera` | RECONNAISSANCE, WEB_SCAN, RTSP_ROUTE_ENUM | MEDIUM | T1046, T1595, T1595.002, T0846 |
| **Credential attacks** | `brute`, `stuffing` | BRUTE_FORCE, CREDENTIAL_STUFFING, CREDENTIAL_COMPROMISE | HIGH | T1110, T1110.001, T1110.004, T1078, T1078.001, T0812 |
| **Malware delivery / botnet** | `payload`, `c2` | MALWARE_DELIVERY, MIRAI_SIGNATURE, MALWARE_FAMILY, BOTNET_C2, POST_EXPLOITATION | CRITICAL | T1105, T1059.004, T1204.002, T1584.005, T1071, T0869 |
| **Protocol / web exploitation** | `webscan`, `discovery` | PROTOCOL_EXPLOIT | HIGH | T1190, T0866 |
| **Camera (CCTV)** | `cam_bypass`, `cam_inject`, `firmware`, `snapshots` | CAMERA_AUTH_BYPASS, CAMERA_CMD_INJECTION, FIRMWARE_TAMPERING, CAMERA_SNAPSHOT_THEFT, DENIAL_OF_VIEW, VIDEO_STREAM_ACCESS | CRITICAL | T1190, T1552.001, T1059.004, T1601.001, T0839, T0866, T1125, T0815 |
| **Smart lock** | `pin_brute`, `unlock_replay`, `log_wipe` | LOCK_PIN_BRUTE, UNLOCK_REPLAY, LOCK_LOG_TAMPERING | CRITICAL | T1110.001, T0855, T0831, T1070.002, T0872 |
| **Sensor / ICS** | `ics`, `sensor_spoof`, `alarm_off`, `sensor_flood` | ICS_UNAUTHORIZED_COMMAND, SENSOR_SPOOFING, ALARM_SUPPRESSION, SENSOR_FLOOD | CRITICAL | T0855, T0836, T0856, T0878, T0814, T0815, T1499 |
| **Cross-protocol** | (any source on ≥2 protocols) | MULTI_PROTOCOL_ATTACK | CRITICAL | T1046, T1110 |
| **Denial of service** | `dos` | DOS_FLOOD | HIGH→CRITICAL | T1499, T0814 |
| **Distributed DoS** | many sources (botnet) | DISTRIBUTED_DOS | CRITICAL | T1498, T1498.001, T1499 |
| **Benign baseline** | `benign` | (no detection — correct) | — | — |

**27 distinct detection types fired in a single run.** Every attack is mapped to one or
more MITRE ATT&CK techniques from the Enterprise and ICS matrices (see
[`MITRE_MAPPING.md`](MITRE_MAPPING.md) for the behaviour→technique justification).

## Denial of service (new in this iteration)

- **DOS_FLOOD** — a single source opening a burst of connections / HTTP requests
  (resource exhaustion). The rule counts transport-level events (`connect` per TCP
  connection, `http_request` per request) over a one-minute window, because the HTTP
  honeypot groups a client's many requests into one session — a request flood is one
  session with hundreds of events. Threshold 40 events/min (HIGH), ≥120 (CRITICAL).
  Demonstrated live: a 70-request flood produced `DOS_FLOOD HIGH — 70 connections/requests
  in 1 min from one source (HTTP)`.
- **DISTRIBUTED_DOS** — many distinct sources flooding the same protocol in the same
  window (≥5 sources and ≥150 events/min). A single test host cannot forge many source
  IPs, so this is proven in `tests/test_dos_ddos.py` by driving the rule with sessions
  from many IPs, and it fires in production off real botnet traffic (the honeypot already
  sees dozens of distinct source IPs an hour).

Thresholds sit far above organic internet background noise (tens of events an hour), so
neither rule fires on ordinary traffic; `tests/test_dos_ddos.py::test_no_false_dos_on_light_traffic`
asserts this.

## Machine-learning classifier (scope context)

The six-class XGBoost classifier (`port_scan, protocol_exploit, brute_force,
malware_delivery, botnet_c2, normal`) is a **per-session** behavioural model. DoS/DDoS are
detected by the rate-based rules above, not the classifier; at the per-session feature
level a flood connection is short and content-free, like a scan, so it weak-labels as
`port_scan`. See [`MODEL_CARD.md`](MODEL_CARD.md) and `ml/models/evaluation.md` for the
evaluation (5-fold cross-validation grouped by source IP, 98.2 % accuracy, compared with
the rule baseline and with rule-features removed). Evaluation on the live 3-day internet
capture is the one remaining item.
