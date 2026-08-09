# 🏴‍☠️ Black Pearl — Day 0 Handover

**Chapter IV · Platform Trilogy — the immune system**
**Author:** kaaaaash (Aaroh Seth)
**Date:** 2026-07-31
**Status:** Day 0 complete (provisioning) — no infrastructure deployed yet.

> Day 0 is prep, not build. The ship is built, named, and provisioned; the Kraken still sleeps.
> First real infra command (`terraform apply`) happens on Day 1.

---

## 1. Environment (the deck)
| Item | Value |
|------|-------|
| Shell | WSL2 (Ubuntu) — host `DESKTOP-4BS4NQA`, user `kaash` |
| Repo path | `~/black-pearl` (inside WSL fs — NOT `/mnt/c`) |
| GitHub | `kaaaaash/black-pearl` (private), `main` tracks `origin` |

### Toolchain (verified)
| Tool | Version |
|------|---------|
| Terraform | v1.15.5 (latest 1.15.8 — update optional) |
| kubectl | v1.36.0 |
| eksctl | 0.226.0 |
| Docker | hello-world OK (WSL2 backend) |
| Helm | v3.20.2 |
| Python | 3.14.4 |
| Node / npm | v20.20.2 / 10.8.2 |
| AWS CLI | 2.34.45 |

---

## 2. AWS
| Item | Value |
|------|-------|
| Account | `974066991644` |
| Region | `ap-south-1` (Mumbai) |
| Build identity | IAM user `black-pearl-builder` (AdministratorAccess) |
| Root usage | None — root keys not in use |
| Key hygiene | First builder key was exposed and ROTATED; one active key remains |
| Budget | `black-pearl-monthly` — \$90/mo, email alerts at 50% (\$45) & 80% (\$72) → aarohseth01@gmail.com |
| Neighbour | `Vibranium-50-dollar-cap` lives in the same account (Black Pearl is a sidecar to the trilogy) |

> ⚠️ Tighten `black-pearl-builder` from AdministratorAccess to least-privilege before any production use.

---

## 3. Repo structure
black-pearl/
├── infra/       # Terraform, EKS, Falco   (empty — built Day 1)
├── kraken/      # Hunter · Analyst · Responder (Python)
├── locker/      # Davy Jones' Locker (React UI)
├── scripts/
│   └── destroy.sh   # nightly teardown (chmod +x)
├── .env.example     # secret template (real .env is git-ignored)
├── .gitignore
├── budget.json          # AWS budget config
├── notifications.json   # AWS budget alert config
├── HANDOVER.md
└── README.md

---

## 4. Guardrails
- **`scripts/destroy.sh`** — one-command nightly teardown (`terraform destroy -auto-approve` against `infra/`). Run it before logging off each build day. Idle days then cost nothing.
- **Budget alarm** — armed and HEALTHY (see AWS table above).

---

## 5. Secrets (`.env` — never committed)
Copy `.env.example` → `.env` and fill:
| Var | Purpose | Status |
|-----|---------|--------|
| `NVIDIA_API_KEY` | Nemotron / NIM — the Analyst's voice | ⬜ pending (free key from build.nvidia.com) |
| `SLACK_WEBHOOK_URL` | Responder's alarm bell | ⬜ pending (api.slack.com/apps) |
| `DATABASE_URL` | Postgres — the Dead Man's Chest | ⬜ pending |
| `AWS_REGION` | ap-south-1 | ✅ |

> 🔒 Rule of the sea: never paste a secret/key/webhook into chat or commit it. It lives only in `.env`.

---

## 6. Status
**Green:** WSL2 deck · full toolchain · GitHub repo · IAM user (off root) · region locked · $90 budget · nightly teardown.
**Pending (browser):** Slack webhook · Nemotron key · Postgres string.
**Deferred to Day 1 (need a live cluster):** Vibranium reachable · Prometheus/Grafana (Harvey) · Argo Rollouts (Shadow/Vibranium).

---

## 7. How to resume next session
​
cd ~/black-pearl
git pull
then run the pre-departure inspection (see Day 0 Notion doc)
aws sts get-caller-identity   # expect user/black-pearl-builder

## 8. Day 1 plan (Foundation)
EKS via Terraform → Falco installed → audit log ingestion live → Hunter baseline running.
Then run the trilogy-salvage checks. Timeline = elapsed *build-days*, not calendar days — college first.

_Build. Break. Ship. Defend._ 🐙
