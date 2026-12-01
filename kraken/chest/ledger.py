"""Write-side client for the Dead Man's Chest.

The database computes the hash chain on insert, so nothing in this file
can choose what the history says. Its only jobs are to make a record
unavoidable and to fail loudly when one cannot be written.

The Responder's rule: no action without a record. If the chest is
unreachable, ChestUnavailable is raised and nothing is done to the
cluster.
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

import psycopg


REPO_ROOT = Path(__file__).resolve().parents[2]
ENV_FILE = REPO_ROOT / ".env"

CONNECT_TIMEOUT_SECONDS = 5

MODES = ("dry_run", "execute")
OUTCOMES = ("planned", "refused", "succeeded", "unchanged", "failed")
ASSESSMENTS = ("likely_malicious", "needs_review", "benign_expected")


INSERT = """
INSERT INTO chest.actions (
    run_id,
    principal,
    finding_kind,
    technique_id,
    assessment,
    confidence,
    action,
    target,
    mode,
    outcome,
    reason,
    detail
) VALUES (
    %s,
    %s,
    %s,
    %s,
    %s,
    %s,
    %s,
    %s,
    %s,
    %s,
    %s,
    %s::jsonb
)
RETURNING id, prev_hash, row_hash, recorded_at
"""


class ChestUnavailable(RuntimeError):
    """The ledger cannot be written. The Responder must not act."""


def load_env(path=ENV_FILE):
    """Read KEY=VALUE lines from .env.

    Deliberately not a dependency.
    """
    values = {}

    if not path.exists():
        return values

    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()

        if not line or line.startswith("#") or "=" not in line:
            continue

        key, _, value = line.partition("=")
        values[key.strip()] = value.strip().strip('"').strip("'")

    return values


def database_url(name="DATABASE_URL"):
    url = os.environ.get(name) or load_env().get(name)

    if not url:
        raise ChestUnavailable(
            "{} is not set in the environment or .env".format(name)
        )

    return url


def require_text(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{} must be a non-empty string".format(field))

    return value


def require_choice(value, allowed, field):
    if value not in allowed:
        raise ValueError(
            "{} must be one of {}, got {!r}".format(
                field,
                ", ".join(allowed),
                value,
            )
        )

    return value


class Chest:
    """One connection, one run identifier, many records."""

    def __init__(self, url=None, run_id=None):
        self.url = url or database_url()
        self.run_id = str(run_id or uuid.uuid4())
        self._connection = None

    def __enter__(self):
        try:
            self._connection = psycopg.connect(
                self.url,
                connect_timeout=CONNECT_TIMEOUT_SECONDS,
            )
        except Exception as error:
            raise ChestUnavailable(
                "cannot reach the chest: {}".format(error)
            ) from error

        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
        return False

    def close(self):
        if self._connection is not None:
            self._connection.close()
            self._connection = None

    def _require_open(self):
        if self._connection is None:
            raise ChestUnavailable(
                "the chest is not open; use it as a context manager"
            )

        return self._connection

    def record(
        self,
        principal,
        finding_kind,
        assessment,
        confidence,
        action,
        target,
        mode,
        outcome,
        reason,
        technique_id=None,
        detail=None,
    ):
        """Append one sealed entry.

        Returns what the database sealed it as.
        """
        require_text(principal, "principal")
        require_text(finding_kind, "finding_kind")
        require_text(action, "action")
        require_text(target, "target")
        require_text(reason, "reason")
        require_text(confidence, "confidence")

        require_choice(
            assessment,
            ASSESSMENTS,
            "assessment",
        )

        require_choice(
            mode,
            MODES,
            "mode",
        )

        require_choice(
            outcome,
            OUTCOMES,
            "outcome",
        )

        if technique_id is not None:
            require_text(technique_id, "technique_id")

        payload = json.dumps(detail or {}, sort_keys=True)

        connection = self._require_open()

        try:
            with connection.cursor() as cursor:
                cursor.execute(
                    INSERT,
                    (
                        self.run_id,
                        principal,
                        finding_kind,
                        technique_id,
                        assessment,
                        confidence,
                        action,
                        target,
                        mode,
                        outcome,
                        reason,
                        payload,
                    ),
                )

                row = cursor.fetchone()

            connection.commit()

        except psycopg.Error as error:
            connection.rollback()

            raise ChestUnavailable(
                "the chest refused the entry: {}".format(error)
            ) from error

        return {
            "id": row[0],
            "prev_hash": row[1],
            "row_hash": row[2],
            "recorded_at": row[3],
            "run_id": self.run_id,
        }

    def verify(self):
        """Ask the database to recompute its own chain."""
        connection = self._require_open()

        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT rows_checked, broken_at, note
                FROM chest.verify_chain()
                """
            )

            row = cursor.fetchone()

        return {
            "rows_checked": row[0],
            "broken_at": row[1],
            "note": row[2],
            "intact": row[1] is None,
        }

    def history(self, principal=None, limit=20):
        """Read back recent entries, newest first."""
        connection = self._require_open()

        query = """
            SELECT
                id,
                recorded_at,
                principal,
                action,
                target,
                mode,
                outcome,
                reason
            FROM chest.actions
        """

        params = []

        if principal:
            query += " WHERE principal = %s"
            params.append(principal)

        query += " ORDER BY id DESC LIMIT %s"
        params.append(int(limit))

        with connection.cursor() as cursor:
            cursor.execute(query, params)
            rows = cursor.fetchall()

        fields = (
            "id",
            "recorded_at",
            "principal",
            "action",
            "target",
            "mode",
            "outcome",
            "reason",
        )

        return [dict(zip(fields, row)) for row in rows]