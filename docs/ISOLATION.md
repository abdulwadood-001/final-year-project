# Outbound isolation — guarantees, testing, and platform notes

A honeypot must accept attacker connections but must **not** be able to initiate its own
outbound traffic: a "compromised" honeypot must not fetch its second-stage malware, join a
botnet, scan others, or exfiltrate data. This document states what is enforced, how it is
tested (including the attacker-triggered DNS case raised in review), and the platform caveats.

## What is enforced

1. **No outbound TCP/UDP to the internet or the LAN.** `deploy/firewall.sh` installs
   `DOCKER-USER` (FORWARD) and `HONEYBOT-INPUT` (INPUT) iptables rules that drop every packet
   a honeypot originates from the honeynet subnet, except replies to inbound attacker
   connections and traffic to the stack's own internal subnets. The `firewall` service
   (host network, `CAP_NET_ADMIN`) applies and re-checks them every 30 s, and the honeypots
   only start after its healthcheck passes.
2. **No external name resolution.** The honeypot services set `dns: 127.0.0.1` in
   `docker-compose.yml`. Docker's embedded resolver (127.0.0.11) still answers internal
   container names (`db`, `redis`) itself, but forwards *external* names to the configured
   upstream — which is now a blackhole — so external lookups fail.

## Why DNS needs a separate control (the review point)

The iptables layer alone does **not** stop name resolution. Docker's embedded resolver runs
inside the daemon and forwards external queries from the **host**, so those packets never
traverse `DOCKER-USER`/FORWARD. Before this fix, a honeypot could still resolve
`example.com` (a DNS-tunnelling / exfiltration channel) even though it could not open a TCP
connection. The connect-based tests passed while this gap was open — which is exactly why the
test suite now includes an **attacker-triggered name-resolution** check, not just port checks.

Measured, on both Windows (Docker Desktop/WSL2) and the Linux server:

| From a honeypot | Before | After `dns: 127.0.0.1` |
|---|---|---|
| TCP connect to 1.1.1.1:443 | blocked | blocked |
| Resolve `example.com` | **succeeds (leak)** | **blocked (gaierror)** |
| Resolve `db` (internal) | works | works |

## How it is tested

`tests/stack_check.sh` (run against a live stack) asserts, from inside the honeypots:

- cannot reach the internet (`1.1.1.1:443`), external DNS server (`8.8.8.8:53`) or the LAN;
- **cannot resolve an external name** (`gethostbyname('example.com')` must fail) — the
  attacker-triggered DNS test;
- can still reach the database and resolve internal container names;
- cannot reach the Docker host (proven with a real listener in the host netns) or the
  management plane (API, ML API, nginx);
- `firewall.sh check` passes and the firewall heartbeat is fresh.

The same DoS/flood an attacker would trigger is also covered: a Mirai-style `wget` payload
sent to a honeypot cannot complete, because both the TCP connection and the DNS lookup it
needs are blocked.

## Platform note — Windows/Docker Desktop is lab-only

HoneyBot is **developed on Windows (Docker Desktop, WSL2 backend) and deployed on Linux**
(the public server runs Ubuntu 24.04). The isolation guarantees above are validated on the
Linux deployment, where iptables/`DOCKER-USER` is the native packet path.

On Docker Desktop for Windows the containers run inside a WSL2 Linux VM. In our testing the
`DOCKER-USER` rules did apply there and outbound TCP was blocked, and the `dns: 127.0.0.1`
control blocks external resolution regardless of platform. **However, iptables behaviour on
the Docker Desktop backend can vary by version and configuration and is not the deployment
target**, so the Windows setup is treated as a **lab / development environment where full
network isolation is not guaranteed**. For any exposed or production deployment, use the
Linux server setup in [`DEPLOY_VPS.md`](DEPLOY_VPS.md), where isolation is enforced and
verified end-to-end (`tests/stack_check.sh` → 76/76, including the egress and DNS checks).

In short, the review's two options are both satisfied: the isolation rule *is* actually
applied and verified on the supported (Linux) platform, and the Windows/Docker-Desktop
setup is explicitly labelled lab-only.
