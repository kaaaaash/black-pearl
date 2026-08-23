#!/usr/bin/env bash
#
# Stop the chest without destroying it.
#
# This never removes the volume. The ledger is append only by design, and a
# teardown script that quietly deletes it would defeat the entire point of
# having one.

set -euo pipefail

NAME="black-pearl-chest"

running="$(docker ps --filter "name=^${NAME}$" --quiet)"

if [ -z "$running" ]; then
  echo "$NAME is not running"
  exit 0
fi

docker stop "$NAME"

echo "stopped. the ledger is still on volume chest-data"