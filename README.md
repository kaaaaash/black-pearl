# 🏴‍☠️ Black Pearl
**Chapter IV of the Platform Trilogy — the immune system.**
An AI-native Kubernetes security operations platform. Assumes breach. Detects, explains, and responds — automatically.

## The Kraken (AI core)
- **Hunter** — watches the cluster, scores every event against baseline
- **Analyst** — turns signal into a plain-English briefing (Nemotron)
- **Responder** — acts: isolate, revoke, roll back — logged before execution

## Structure
- `infra/`   — Terraform, EKS, Falco
- `kraken/`  — Hunter · Analyst · Responder
- `locker/`  — Davy Jones' Locker (React UI)
- `scripts/` — teardown & tooling

> Build. Break. Ship. Defend.
