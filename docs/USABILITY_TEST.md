# Usability test of the SOC dashboard (NFR-U-02)

**Requirement:** the dashboard shall be usable without training by users with a basic
cybersecurity background. This is checked with 3–5 participants (classmates from BS Cyber
Security are a good fit), the standard System Usability Scale (SUS), and timed tasks.

## Set-up (10 minutes)

1. Stack running with data: `SIM=1 bash tests/stack_check.sh` once, so every page has content.
2. One laptop, browser at `https://localhost/`, already signed in.
3. Do **not** explain the dashboard. Say only: "This is a SOC dashboard for an IoT honeypot."
4. One observer writes down time per task and where the participant hesitated.

## Tasks (stop each after 3 minutes)

| # | Task | Done when … |
|---|---|---|
| T1 | Which attacker IP is the most dangerous right now? | names the top IP on Overview or Attackers |
| T2 | What did that attacker type on the device? | opens one of its sessions and reads a command |
| T3 | Was any malware uploaded? Which family? | Malware page, names a YARA/ClamAV family |
| T4 | Which device is most at risk in the next 6 hours, and why? | AI analysis or Devices, reads the reasons |
| T5 | Download the indicators for our SIEM. | STIX download on IOCs or Reports |
| T6 | Find every event that contains `wget`. | uses the search box |
| T7 | Read the AI report of a critical session. | session page → Incident report |
| T8 | Sign out. | uses "Sign out" |

## Questionnaire (SUS) – 1 = strongly disagree … 5 = strongly agree

1. I think that I would like to use this dashboard frequently.
2. I found the dashboard unnecessarily complex.
3. I thought the dashboard was easy to use.
4. I think that I would need the support of a technical person to be able to use it.
5. I found the various functions well integrated.
6. I thought there was too much inconsistency in this dashboard.
7. I would imagine that most people would learn to use it very quickly.
8. I found the dashboard very cumbersome to use.
9. I felt very confident using the dashboard.
10. I needed to learn a lot of things before I could get going with it.

**Score:** for odd items subtract 1, for even items subtract the answer from 5; sum × 2.5
→ 0–100. Above 68 is above average; the requirement counts as met at **≥ 68** with all
tasks T1–T8 completed by most participants.

## Result table (fill in)

| Participant | T1 | T2 | T3 | T4 | T5 | T6 | T7 | T8 | SUS |
|---|---|---|---|---|---|---|---|---|---|
| P1 | | | | | | | | | |
| P2 | | | | | | | | | |
| P3 | | | | | | | | | |
| **Average** | | | | | | | | | |

Record times in seconds or "failed". Note every place where someone hesitated: these are
the improvements to list in the report.
