# Module 8 evaluation (2026-11-29T20:41:17+00:00)

1710 labelled sessions of 1797; 5-fold StratifiedGroupKFold by source IP. Classes: {'protocol_exploit': 61, 'brute_force': 812, 'port_scan': 562, 'malware_delivery': 141, 'botnet_c2': 96, 'normal': 38}.

| Model | Sessions | Accuracy | Macro F1 |
|---|---|---|---|
| XGBoost (all features) | 1710 | 0.879 | 0.834 |
| XGBoost without rule features | 1710 | 0.879 | 0.832 |
| Rule baseline (weak labels) | 1710 | 0.543 | 0.485 |

Per class (XGBoost, all features):

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| malware_delivery | 0.422 | 0.674 | 0.519 | 141 |
| botnet_c2 | 0.979 | 0.979 | 0.979 | 96 |
| protocol_exploit | 1.000 | 1.000 | 1.000 | 61 |
| brute_force | 0.928 | 0.839 | 0.881 | 812 |
| port_scan | 0.979 | 0.977 | 0.978 | 562 |
| normal | 0.697 | 0.605 | 0.648 | 38 |

Confusion matrix (rows = true, columns = predicted):

| | malware_delivery | botnet_c2 | protocol_exploit | brute_force | port_scan | normal |
|---|---|---|---|---|---|---|
| malware_delivery | 95 | 0 | 0 | 46 | 0 | 0 |
| botnet_c2 | 0 | 94 | 0 | 1 | 1 | 0 |
| protocol_exploit | 0 | 0 | 61 | 0 | 0 | 0 |
| brute_force | 130 | 0 | 0 | 681 | 0 | 1 |
| port_scan | 0 | 2 | 0 | 2 | 549 | 9 |
| normal | 0 | 0 | 0 | 4 | 11 | 23 |

Isolation Forest: alert threshold 0.7672; AUC when a class was never seen in training: {'malware_delivery': 0.466, 'botnet_c2': 0.866, 'protocol_exploit': 0.929, 'brute_force': 0.566, 'port_scan': 0.807, 'normal': 0.736}.

LSTM forecaster (60 epochs, 6000 windows): MAE 46.54 events/hour vs 50.52 for 'same as last hour'; on real data 4.14 vs 2.63.

Inference latency: 3.24 ms per session (target < 100 ms).

Top features: distinct_cmds, commands, cmd_entropy, exec_attempts, mqtt_control, state_changes, mqtt_publishes, rtsp_requests, proto_SSH, proto_RTSP, mean_cmd_len, max_cmd_len
