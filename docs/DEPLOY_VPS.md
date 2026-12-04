# Deploying HoneyBot-IoT on an internet-facing server

Only with the supervisor's written approval (SRS §7.3, `docs/SUPERVISOR_SIGNOFF.md` C1).

## 1. Create the server (Azure for Students)

* Ubuntu Server 24.04 LTS, size **B2ms** (2 vCPU, 8 GB RAM), 64 GB disk.
* Authentication: **SSH public key**. Paste the contents of `~/.ssh/honeybot_vps.pub`.
  Admin username: `azureuser`.
* Networking → network security group, inbound rules (source *Any*, TCP):

| Port | Purpose |
|---|---|
| **50022** | the server's own SSH (admin). Add this **before** running setup |
| 22, 23 | SSH / Telnet honeypots |
| 80, 443, 8080–8082, 8443 | HTTP honeypots (camera, lock, sensor) |
| 554 | RTSP camera |
| 1883 | MQTT broker |
| 2222, 2323 | lab ports of the SSH / Telnet honeypots |

Never open 5432 (database), 6379 (Redis) or the dashboard ports; they are bound to
the server's loopback.

### Or: Amazon Web Services (EC2)

The same scripts work unchanged on AWS; only the console steps differ.

1. **Account / credit**: AWS Free Tier machines (t2/t3.micro, 1 GB RAM) are too small for the
   19 containers. Use **AWS Academy Learner Lab** or **AWS Educate** student credit if your
   university offers it, otherwise a normal account (about USD 0.08/hour for a t3.large;
   stop the instance when not needed, delete it after the evaluation).
2. **EC2 → Launch instance**
   * AMI: **Ubuntu Server 24.04 LTS (x86_64)**
   * Type: **t3.large** (2 vCPU, 8 GB) — same as the Azure B2ms
   * Key pair: **Import** `~/.ssh/honeybot_vps.pub` (Actions → Import key pair) and select it
   * Storage: **64 GB gp3**
3. **Security group** (inbound, source `0.0.0.0/0`, TCP): exactly the ports in the table
   above (50022, 22, 23, 80, 443, 554, 1883, 2222, 2323, 8080–8082, 8443). Nothing else.
4. **Elastic IP**: allocate one and associate it with the instance, so the address does not
   change when the instance is stopped and started.
5. Admin user on AWS Ubuntu images is **`ubuntu`** (not `azureuser`): use `ubuntu@<IP>` in
   every command below.

AWS permits honeypots on your own instances; the isolation firewall makes sure the
instance never attacks anyone (AWS's acceptable-use policy forbids that). Isolation has
two layers — iptables (`DOCKER-USER`) for outbound TCP/UDP, and `dns: 127.0.0.1` on the
honeypots to blackhole external name resolution (which iptables cannot see). Both are
verified by `tests/stack_check.sh`, including an attacker-triggered DNS-resolution check.
See [`ISOLATION.md`](ISOLATION.md) for the full guarantees and the Windows lab-only note.

## 2. Copy the project and run setup

From the project folder on your PC (port 22 is still the real SSH at this point):

```bash
tar --exclude=node_modules --exclude=.env --exclude=ml/models/*.json.gz -czf hb.tgz .
scp -i ~/.ssh/honeybot_vps hb.tgz azureuser@<IP>:~
ssh -i ~/.ssh/honeybot_vps azureuser@<IP>
mkdir honeybot && tar -xzf hb.tgz -C honeybot && cd honeybot
sudo bash deploy/vps/setup.sh
```

`setup.sh` moves the admin SSH to **50022**, installs Docker, creates `.env` with random
passwords, downloads GeoIP, builds and starts the stack with `docker-compose.prod.yml`,
and installs the cron jobs (integrity check every 15 min, uptime sample every 5 min).

From now on, connect with `ssh -i ~/.ssh/honeybot_vps -p 50022 azureuser@<IP>`.

## 3. Open the dashboard

```bash
ssh -i ~/.ssh/honeybot_vps -p 50022 -L 8443:127.0.0.1:9443 azureuser@<IP>
```

Then browse to <https://localhost:8443/>. The certificate is self-signed. Log in as
`admin` with `DASHBOARD_PASSWORD` from the server's `.env`, or with the password printed
by `docker compose logs auth-init`.

## 4. Check it works

```bash
docker compose ps                                   # all services "running" / "healthy"
bash tests/stack_check.sh                            # live checks
sudo iptables -S DOCKER-USER | head                 # isolation rules present
bash deploy/vps/uptime.sh report                    # NFR-R-01 uptime per port
```

From your PC: `nc -vz <IP> 23` must connect, and `nc -vz <IP> 5432` must fail.
Real attackers usually show up within minutes.

## 5. Day-to-day

| Task | Command |
|---|---|
| logs of one service | `docker compose logs -f --tail 50 intel` |
| restart after a change | `docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build` |
| backup now | `docker compose exec backup /backup.sh` |
| label real sessions | `docker compose exec intel python -m ml.label_tool sheet --days 3 --n 150 --out /app/data/label_sheet.csv` |
| retrain on real data | `docker compose --profile train run --rm ml-train` |
| LLM narrator | the B2ms has no GPU: an 8B model on 2 vCPUs takes far longer than 30 s per report, so leave `OLLAMA_URL` empty on the server (template reports). For the demo, the laptop runs the LLM (see USER_MANUAL) |
| stop everything | `docker compose down` (data stays in volumes) |

## 6. Shutting down after the evaluation

Export what the report needs (dashboard → Reports → JSON/CSV/STIX, already pseudonymised),
then delete the Azure resource group. Deleting it removes every disk and IP address.
