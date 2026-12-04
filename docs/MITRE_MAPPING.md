# MITRE ATT&CK mapping — justification

This document answers the review point asking us to *justify* the MITRE ATT&CK mapping:
to explain how the **observed behaviour** in each honeypot session is mapped to the
appropriate tactic and technique, rather than presenting technique IDs without reasoning.

HoneyBot maps at two levels, both in `intel/mitre.py`:

1. **Detection → technique(s)** — `TECHNIQUES_BY_TYPE`: each detection type carries the
   techniques its triggering behaviour demonstrates.
2. **Command → technique(s)** — `tag_command()`: individual shell commands an intruder
   runs after "logging in" are tagged by regular expression, so the session timeline shows
   ATT&CK techniques against the exact commands observed.

Both matrices are used: **Enterprise** (`T1xxx`) for the host/network behaviour and **ICS**
(`T0xxx`) for the actions against the simulated camera, lock and sensor, because those are
operational-technology devices and the ICS matrix is the one defenders of such devices use.

The mapping is evidence-driven: a technique is attached only when the honeypot has recorded
the concrete behaviour that defines that technique. Below, each mapping is justified by the
observable that triggers it.

## By tactic

### Reconnaissance (TA0043) / Discovery (TA0007)
| Observed behaviour (trigger) | Detection | Technique | Why |
|---|---|---|---|
| One source opens connections to ≥3 honeypot ports in 5 min with no login | RECONNAISSANCE | **T1046** Network Service Discovery, **T0846** ICS Remote System Discovery | Probing multiple services to learn what is running is service discovery; against OT devices the ICS equivalent applies. |
| ≥10 requests to non-existent paths (404) in 10 min | WEB_SCAN | **T1595.002** Active Scanning: Vulnerability Scanning, **T1595** | Requesting many known-vulnerable paths is automated vulnerability scanning. |
| ≥3 distinct RTSP stream paths enumerated | RTSP_ROUTE_ENUM | **T1595**, **T0846** | Cameradar-style stream-path brute force is active scanning / remote device discovery. |
| Post-login `uname`, `cat /proc/cpuinfo`, `ps`, `ifconfig`, `whoami`… | POST_EXPLOITATION | **T1082** System Information, **T1016** Network Config, **T1057** Process, **T1033** Owner/User Discovery | Each discovery command maps to its specific Discovery technique via `tag_command()`. |

### Credential Access (TA0006)
| Observed behaviour | Detection | Technique | Why |
|---|---|---|---|
| ≥5 failed logins from one source in 10 min | BRUTE_FORCE | **T1110** Brute Force, **T1110.001** Password Guessing | Repeated guessing of credentials is the definition of brute force / password guessing. |
| One password tried across ≥3 usernames | CREDENTIAL_STUFFING | **T1110.004** Credential Stuffing | Reusing one secret across many accounts is stuffing, not guessing. |
| A successful login with a factory-default pair | CREDENTIAL_COMPROMISE | **T1078** Valid Accounts, **T1078.001** Default Accounts, **T0812** ICS Default Credentials | Using working default credentials is valid-accounts / default-accounts; ICS devices add T0812. |
| Reading `/etc/passwd`, `config.json`, camera config file | (command / CAMERA_AUTH_BYPASS) | **T1552.001** Credentials in Files | Harvesting stored credentials from files. |

### Execution (TA0002) / Initial Access (TA0001)
| Observed behaviour | Detection | Technique | Why |
|---|---|---|---|
| Exploit path / payload against a web interface (traversal, CGI, Log4Shell, CVE paths) | PROTOCOL_EXPLOIT, CAMERA_CMD_INJECTION | **T1190** Exploit Public-Facing Application, **T0866** ICS Exploitation of Remote Services, **T1059.004** Unix Shell | Exploiting an internet-facing service to run code is T1190/T0866; a shell command carried in the exploit adds T1059.004. |
| `wget`/`curl`/`tftp` fetching a second-stage binary | MALWARE_DELIVERY | **T1105** Ingress Tool Transfer, **T1204.002** Malicious File, **T1059.004** | Downloading and running a payload is ingress tool transfer + user/!execution of a malicious file. |
| `/bin/busybox MIRAI`, known family strings | MIRAI_SIGNATURE, MALWARE_FAMILY | **T1584.005** Botnet, **T1059.004**, **T1078.001** | The busybox-applet signature and family strings identify botnet malware joining infrastructure. |

### Command and Control (TA0011)
| Observed behaviour | Detection | Technique | Why |
|---|---|---|---|
| MQTT wildcard subscribe + publishing to control topics | BOTNET_C2 | **T1071** Application Layer Protocol, **T0869** ICS Standard Application Layer Protocol | Abusing an application protocol (MQTT) for control traffic is C2 over an application-layer protocol. |

### Impact (TA0040) — Enterprise and ICS
| Observed behaviour | Detection | Technique | Why |
|---|---|---|---|
| Single-source connection/request flood (≥40 events/min) | DOS_FLOOD | **T1499** Endpoint Denial of Service, **T0814** ICS Denial of Service | Exhausting a device's resources from one source is endpoint DoS; against an OT device the ICS DoS technique applies. |
| ≥5 sources flooding together (≥150 events/min) | DISTRIBUTED_DOS | **T1498** Network DoS, **T1498.001** Direct Network Flood, **T1499** | A coordinated multi-source flood is a network/direct-flood DoS. |
| Camera recording switched off | DENIAL_OF_VIEW | **T0815** ICS Denial of View | Disabling the operator's view of the device is the ICS Denial-of-View technique. |
| Unauthorised device-control command (unlock, threshold change) | ICS_UNAUTHORIZED_COMMAND | **T0855** Unauthorized Command Message, **T0836** Modify Parameter | Sending a control message without authority / changing a parameter are the matching ICS techniques. |
| Fake sensor readings published | SENSOR_SPOOFING | **T0856** Spoof Reporting Message | Injecting false telemetry is spoofing a reporting message. |
| Alarm disabled / thresholds moved out of range | ALARM_SUPPRESSION | **T0878** Alarm Suppression, **T0836** | Suppressing alarms and modifying the alarm parameter. |
| Firmware image pushed to the camera | FIRMWARE_TAMPERING | **T1601.001** Patch System Image, **T0839** ICS Module Firmware | Overwriting device firmware maps to the firmware-modification techniques. |
| Access/log deletion on the lock | LOCK_LOG_TAMPERING | **T1070.002** Clear Linux Logs, **T0872** ICS Indicator Removal | Clearing logs to hide activity is indicator removal. |

### Post-exploitation: Impact, Exfiltration, Command-and-Control
| Observed behaviour | Detection | Technique | Why |
|---|---|---|---|
| Miner binary dropped + `stratum+tcp` mining-pool command | CRYPTOMINING | **T1496** Resource Hijacking | Using the device's CPU to mine cryptocurrency is resource hijacking. |
| Reading `/etc/shadow`/config and piping to `nc` / `curl -T` | DATA_EXFILTRATION | **T1041** Exfiltration Over C2 Channel, **T1048** Over Alternative Protocol | Sending stolen data out over the attacker's channel / an alternative protocol. |
| `ssh -R/-L/-D`, `proxychains`, `chisel`, `socat` | TUNNELING_PIVOT | **T1572** Protocol Tunneling, **T1090** Proxy | Opening a tunnel/proxy to pivot through the device into the network. |
| `rm -rf /`, `dd if=/dev/zero`, `openssl enc -out`, `shred` | DATA_DESTRUCTION | **T1485** Data Destruction, **T1486** Data Encrypted for Impact | Wiping or encrypting device data (destructive / ransomware behaviour). |

### Device-specific (CVE-backed)
| Observed behaviour | Detection | Technique | Why |
|---|---|---|---|
| Hikvision backdoor parameter (CVE-2017-7921) returns config/user list | CAMERA_AUTH_BYPASS | **T1190**, **T1552.001**, **T0866** | Exploiting the public interface to bypass auth and read stored credentials. |
| Hikvision command injection (CVE-2021-36260) | CAMERA_CMD_INJECTION | **T1190**, **T1059.004**, **T0866** | Injecting a shell command through the exploit. |
| Snapshot harvesting from the camera | CAMERA_SNAPSHOT_THEFT, VIDEO_STREAM_ACCESS | **T1125** Video Capture, **T1078.001** | Capturing video/images from the device. |
| Keypad PIN guessing | LOCK_PIN_BRUTE | **T1110.001**, **T0855** | Guessing the PIN, then issuing the control message. |
| Replayed / retained unlock message | UNLOCK_REPLAY | **T0855**, **T0831** Manipulation of Control | Replaying a control message to manipulate the lock. |

## Command-level tagging

`tag_command()` tags the exact post-login commands, so a session timeline reads, e.g.:

| Command observed | Technique |
|---|---|
| `wget http://.../x` | T1105 Ingress Tool Transfer |
| `chmod 777 /tmp/x` | T1222.002 Linux File Permissions Modification |
| `./x` / `sh /tmp/a.sh` | T1204.002 Malicious File |
| `uname -a`, `cat /proc/cpuinfo` | T1082 System Information Discovery |
| `rm -rf`, `history -c` | T1070.004 File Deletion |
| `crontab`, `/etc/cron…` | T1053.003 Cron |
| `/bin/busybox MIRAI` | T1584.005 Botnet |
| `xmrig … stratum+tcp://…` | T1496 Resource Hijacking |
| `ssh -R …`, `proxychains`, `chisel` | T1572 Protocol Tunneling |
| `dd if=/dev/zero of=/…`, `shred`, `openssl enc -out` | T1485 Data Destruction |

Every technique ID used is defined with its human-readable name in `NAMES`
(`intel/mitre.py`), and `tests/test_device_attacks.py` + `tests/test_v10.py` assert that
**every** detection type has a non-empty, named technique list — so the mapping cannot drift
out of sync with the detections.

## Validation against real attackers

The mapping is not only exercised by the simulator. On the live internet-facing deployment,
real botnet traffic produced the same techniques against the honeypot — e.g. a single source
was tagged with T1110 (Brute Force), T1105 (Ingress Tool Transfer), T1584.005 (Botnet) and
T1190 (Exploit Public-Facing Application), and scored 100/100 — confirming the behaviour→technique
mapping holds on genuine attacks, not just generated ones.
