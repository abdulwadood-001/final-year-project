# Module 8 evaluation (2026-12-03T17:01:25+00:00)

1871 labelled sessions of 5086; 5-fold StratifiedGroupKFold by source IP. Classes: {'port_scan': 475, 'protocol_exploit': 240, 'brute_force': 669, 'malware_delivery': 131, 'botnet_c2': 320, 'normal': 36}.

| Model | Sessions | Accuracy | Macro F1 |
|---|---|---|---|
| XGBoost (all features) | 1871 | 0.982 | 0.935 |
| XGBoost without rule features | 1871 | 0.980 | 0.934 |
| Rule baseline (weak labels) | 1871 | 0.645 | 0.525 |

Per class (XGBoost, all features):

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| malware_delivery | 0.985 | 0.985 | 0.985 | 131 |
| botnet_c2 | 0.997 | 0.988 | 0.992 | 320 |
| protocol_exploit | 0.976 | 0.996 | 0.986 | 240 |
| brute_force | 0.997 | 1.000 | 0.999 | 669 |
| port_scan | 0.981 | 0.968 | 0.975 | 475 |
| normal | 0.658 | 0.694 | 0.676 | 36 |

Confusion matrix (rows = true, columns = predicted):

| | malware_delivery | botnet_c2 | protocol_exploit | brute_force | port_scan | normal |
|---|---|---|---|---|---|---|
| malware_delivery | 129 | 0 | 2 | 0 | 0 | 0 |
| botnet_c2 | 0 | 316 | 4 | 0 | 0 | 0 |
| protocol_exploit | 0 | 1 | 239 | 0 | 0 | 0 |
| brute_force | 0 | 0 | 0 | 669 | 0 | 0 |
| port_scan | 1 | 0 | 0 | 1 | 460 | 13 |
| normal | 1 | 0 | 0 | 1 | 9 | 25 |

Isolation Forest: alert threshold 0.6344; AUC when a class was never seen in training: {'malware_delivery': 0.703, 'botnet_c2': 0.793, 'protocol_exploit': 0.794, 'brute_force': 0.503, 'port_scan': 0.736, 'normal': 0.556}.

LSTM forecaster (60 epochs, 6000 windows): MAE 46.54 events/hour vs 50.52 for 'same as last hour'; no real series of 30 h yet.

Inference latency: 2.65 ms per session (target < 100 ms).

Top features: proto_RTSP, mean_cmd_len, ip_payload_2m, device_exploits, rtsp_requests, ip_rtsp_2m, snapshot_grabs, reading_writes, ip_commands_2m, ip_control_2m, distinct_usernames, mqtt_publishes
