# HoneyBot-IoT v1.0 — Items for the supervisor's sign-off

Everything in the scope and SRS is implemented. These points differ from the documents or
need a decision. Please tick and sign.

## A. Technology changes (function complete, different tool)

| # | SRS names | Built with | Reason | Agreed |
|---|---|---|---|---|
| 1 | Mosquitto broker | own MQTT 3.1.1 broker | every packet logged; attacker messages never relayed | ☐ |
| 2 | Twisted + GStreamer (RTSP) | asyncio server + pre-encoded H.264 sent as RTP | same behaviour, real video (FFmpeg decodes it) | ☐ |
| 3 | telnetlib3 | asyncio with own Telnet handling | full control of negotiation and logging | ☐ |
| 4 | SQLAlchemy | psycopg2, parameterised SQL | fewer dependencies | ☐ |
| 5 | Socket.IO | native WebSocket | no extra dependency; 25 ms | ☐ |
| 6 | Leaflet.js | offline d3 map with heat layer | works without a tile server on an isolated network | ☐ |
| 7 | TensorFlow LSTM | LSTM in NumPy (gradient-checked) | small images, no pickle | ☐ |
| 8 | K3s, Celery | Docker Compose, worker loop | single-host research deployment (LI-11) | ☐ |
| 9 | Next.js, Zustand, shadcn | React + TanStack SPA | static files, no Node server to secure | ☐ |

## B. Change requests

| # | Requirement | Change | Agreed |
|---|---|---|---|
| 1 | FR-AI-04: train on the Cowrie dataset (200 000 labelled sessions) | Cowrie data is not labelled for the six classes; the model is trained on our own labelled lab traffic (ground truth per scenario) and will be retrained on hand-labelled real sessions | ☐ |
| 2 | NFR-S-07: pseudonymise IPs before storage | real IPs stay in the private database (needed for GeoIP, blocking, STIX); all exports are pseudonymised and data is deleted after 90 days | ☐ |

## C. Decisions

| # | Question | Answer |
|---|---|---|
| 1 | Approval for the public (internet-facing) deployment — date and conditions | |
| 2 | Correct supervisor name in all documents: Mrs. Sara Ali or Mrs. Sara Naveed | |
| 3 | Degree period on the title page: 2023–2026 or 2023–2027 | |
| 4 | Owner of Module 4 (scope §12 says Abdul Wadood, the WBS says Abdul Rahman) | |

## D. Needs the deployment or people (not code)

* FR-AI-07 two weeks of real traffic as AI baseline; NFR-R-01 99 % uptime — after C1.
* NFR-U-02 usability test with 3–5 participants (`docs/USABILITY_TEST.md`).
* Live Telegram / Slack / e-mail alert with real accounts.

Supervisor: ____________________   Date: __________   Signature: ____________________
