#!/usr/bin/env bash
set -euo pipefail

# 🐙 Black Pearl — nightly teardown. The ship never idles overnight.
# Destroys all infra so idle days cost nothing. Re-run `terraform apply` to sail again.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/infra"

echo "🏴‍☠️  Releasing the Kraken's grip — destroying Black Pearl infra..."
terraform destroy -auto-approve

echo "⚓  All hands ashore. Nothing left running. Coin saved."
