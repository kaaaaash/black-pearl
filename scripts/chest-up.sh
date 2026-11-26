#!/usr/bin/env bash
#
# Start the Dead Man's Chest locally.
#
# There is no compose plugin on this machine, so this is plain docker run.
# Running it twice is safe: an existing container is started rather than
# replaced, because replacing it would mean a new empty ledger.

set -euo pipefail

NAME="black-pearl-chest"
IMAGE="postgres:17-alpine"
VOLUME="chest-data"
PUBLISH="127.0.0.1:5432:5432"
SUPERUSER_PASSWORD="${CHEST_SUPERUSER_PASSWORD:-pearl-local-dev}"

running="$(docker ps --filter "name=^${NAME}$" --quiet)"

if [ -n "$running" ]; then
  echo "$NAME is already running"
  exit 0
fi

existing="$(docker ps --all --filter "name=^${NAME}$" --quiet)"

if [ -n "$existing" ]; then
  echo "starting the existing $NAME, the ledger is on volume $VOLUME"
  docker start "$NAME"
  exit 0
fi

echo "creating $NAME"

docker run --detach --name "$NAME" \
  --env POSTGRES_PASSWORD="$SUPERUSER_PASSWORD" \
  --volume "$VOLUME":/var/lib/postgresql/data \
  --publish "$PUBLISH" \
  "$IMAGE"

echo
echo "the container is up but the schema is not. finish setup with:"
echo "  docker exec -i $NAME createdb -U postgres black_pearl"
echo "  docker exec -i $NAME createdb -U postgres black_pearl_test"
echo "  docker exec -i $NAME psql -U postgres -d black_pearl -v ON_ERROR_STOP=1 < db/001_chest.sql"
echo "  docker exec -i $NAME psql -U postgres -d black_pearl_test -v ON_ERROR_STOP=1 < db/001_chest.sql"
echo "  docker exec -i $NAME psql -U postgres -d black_pearl -v ON_ERROR_STOP=1 < db/002_unchanged_outcome.sql"
echo "  docker exec -i $NAME psql -U postgres -d black_pearl_test -v ON_ERROR_STOP=1 < db/002_unchanged_outcome.sql"