# AI Platform Security Lab

[![authz-matrix](https://github.com/mail2ramya17/ai-platform-security-lab/actions/workflows/authz-matrix.yml/badge.svg)](https://github.com/mail2ramya17/ai-platform-security-lab/actions/workflows/authz-matrix.yml)

This is a hands-on lab for securing a **multi-tenant AI/ML platform API**. It covers broken access control (IDOR/BFLA), edge WAF and bot mitigation, security monitoring, multi-cloud posture, and zero-trust access for a distributed engineering team.

It runs locally with Docker. Every control is defined as code, and the authorization tests work as a CI gate.

> ⚠️ `app/app.py` is **deliberately vulnerable** when `SECURE=0`. It is for local testing only.

## Architecture

```mermaid
flowchart LR
    S[Scanners / bots<br/>sqlmap, nuclei, .env probes] -->|blocked 403| W
    U[Tenant users<br/>alice@acme, bob@globex, admin] --> W
    subgraph Edge
      W[WAF<br/>ModSecurity + OWASP CRS<br/>= Cloudflare rules in Terraform]
    end
    W --> A[AI Platform API<br/>training jobs per tenant]
    A -->|JSON security logs| D[(Datadog<br/>detections & monitors)]
    W -->|WAF logs| D
    CI[CI: authz matrix test] -.->|gate| A
```

## What it demonstrates

| Area | Implementation | Tools |
|---|---|---|
| Access-control testing | Identity × endpoint matrix catches **horizontal (IDOR)** and **vertical (BFLA)** flaws and exits non-zero, so it works as a CI gate | Python, Burp Suite |
| Edge hardening | Blocks sensitive-file probes and scanner user agents, challenges unverified bots, rate-limits logins. Rolled out **log → block** | ModSecurity + OWASP CRS, Cloudflare Terraform |
| Detection engineering | Structured JSON auth decisions → Datadog monitors for enumeration, privilege escalation, scanner bursts and credential stuffing | Datadog |
| Multi-cloud posture | Read-only CIS/IAM/exposure scan across AWS, GCP and Azure, plus unused-access evidence | Prowler, IAM Access Analyzer, GCP Recommender |
| Zero Trust | Least-privilege ZTNA ACL with device posture (MDM-managed only for prod) and built-in policy tests | Tailscale, Jamf posture |

## Results

**1. Vulnerable mode: the authz matrix finds 7 flaws**
```
GET  /api/jobs/101               bob    200  deny   FAIL  <-- HORIZONTAL (IDOR)
GET  /api/jobs/102               alice  200  deny   FAIL  <-- HORIZONTAL (IDOR)
GET  /api/jobs/102               admin  200  deny   FAIL  <-- HORIZONTAL (IDOR)
GET  /api/admin/users            alice  200  deny   FAIL  <-- VERTICAL (BFLA)
GET  /api/admin/users            bob    200  deny   FAIL  <-- VERTICAL (BFLA)
POST /api/admin/rotate-model-key alice  200  deny   FAIL  <-- VERTICAL (BFLA)
POST /api/admin/rotate-model-key bob    200  deny   FAIL  <-- VERTICAL (BFLA)
7 failure(s)
```
The admin user crossing tenants (`acme` admin reading a `globex` training job) is also caught. Role checks and tenant isolation are separate controls, and an admin role shouldn't bypass tenant boundaries.

**2. Secure mode (`SECURE=1`): 0 failures.** The API enforces object-level checks (returning 404 for other tenants' objects, so it doesn't confirm they exist) and function-level role checks.

**3. WAF: scanners get 403 and legitimate traffic gets 200**
```
/.env, /.git/config, /.aws/credentials, /backup.sql      -> 403
sqlmap / nuclei user agents, SQLi, XSS payloads          -> 403
/health, tenant API call, admin API (with admin token)    -> 200
```

## Quick start
```bash
docker compose up -d --build              # vulnerable mode
python3 scripts/authz_matrix.py           # 7 failures
SECURE=1 docker compose up -d --build     # fixed
python3 scripts/authz_matrix.py           # 0 failures

WAF_MODE=DetectionOnly docker compose up -d && bash scripts/simulate_scanners.sh   # observe
WAF_MODE=On docker compose up -d && bash scripts/simulate_scanners.sh              # enforce
```
Optional Datadog: `DD_API_KEY=... docker compose --profile datadog up -d`

## Datadog detections
| Monitor | Query | Detects |
|---|---|---|
| IDOR enumeration | `service:ai-api @decision:deny-authz-horizontal` by `@user` > 5 / 5m | Object-ID walking across tenants |
| Privilege escalation | `service:ai-api @decision:deny-authz-vertical` > 0 | Non-admin calling admin functions |
| Credential stuffing | `service:ai-api @status:401` by `@client_ip` > 20 / 5m | Token / password spraying |
| Scanner burst | `service:edge-waf` by `@client_ip` > 50 / 1m | Automated reconnaissance |

## Phased rollout
| Phase | Timeline | Deliverables |
|---|---|---|
| Quick wins | Weeks 0–2 | Edge probe and scanner rules (log → block), auth rate limits, everything in Terraform, critical exposure triage, Prowler baseline |
| Stabilize | Weeks 3–8 | Least-privilege IAM from usage data, org guardrails, Datadog detection pack, authz and container scans as CI gates, ZTNA tied to MDM posture |
| Mature | Months 3–6 | CSPM build-vs-buy, EDR rollout, access reviews, AI-pipeline threat models (OWASP LLM Top 10), security metrics |

## Repository layout
```
app/                 multi-tenant AI platform API (vulnerable / secure modes)
scripts/             authz_matrix.py (CI gate), simulate_scanners.sh
waf/                 ModSecurity custom rules (mirror of the Cloudflare rules)
terraform/cloudflare Cloudflare WAF, managed rules and rate limiting as code
posture/             Prowler multi-cloud posture scan
tailscale/           ZTNA ACL with device posture and policy tests
```

Related repos: [k8s-cloud-security-lab](https://github.com/mail2ramya17/k8s-cloud-security-lab) · [cloudflare-edge-hardening-terraform](https://github.com/mail2ramya17/cloudflare-edge-hardening-terraform) · [aks-eks-policy-as-code](https://github.com/mail2ramya17/aks-eks-policy-as-code)

---
**Ramya Kanderi**, Senior Application Security & DevSecOps Engineer · [LinkedIn](https://linkedin.com/in/ramya-kanderi)
