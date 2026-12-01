-- The Dead Man's Chest: an append-only record of every action the Responder
-- takes, and every action it refuses to take.
--
-- The hash chain is computed by the database on insert, not by the caller.
-- The application cannot choose what its own history says.

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS chest;

CREATE TABLE chest.actions (
    id           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recorded_at  timestamptz NOT NULL DEFAULT now(),
    run_id       uuid        NOT NULL,
    principal    text        NOT NULL,
    finding_kind text        NOT NULL,
    technique_id text,
    assessment   text        NOT NULL,
    confidence   text        NOT NULL,
    action       text        NOT NULL,
    target       text        NOT NULL,
    mode         text        NOT NULL,
    outcome      text        NOT NULL,
    reason       text        NOT NULL,
    detail       jsonb       NOT NULL DEFAULT '{}'::jsonb,
    prev_hash    char(64)    NOT NULL,
    row_hash     char(64)    NOT NULL,
    CONSTRAINT actions_mode_known
        CHECK (mode IN ('dry_run', 'execute')),
    CONSTRAINT actions_outcome_known
        CHECK (outcome IN ('planned', 'refused', 'succeeded', 'unchanged', 'failed')),
    CONSTRAINT actions_assessment_known
        CHECK (assessment IN ('likely_malicious', 'needs_review', 'benign_expected'))
);

COMMENT ON TABLE chest.actions IS
    'Append only. Updates, deletes and truncates are refused by trigger.';

-- The exact bytes the chain is computed over. Timestamps are rendered in UTC
-- with fixed precision so that verification does not depend on the session's
-- timezone or date style.
CREATE FUNCTION chest.row_payload(r chest.actions) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
    SELECT concat_ws('|',
        to_char(r.recorded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'),
        r.run_id::text,
        r.principal,
        r.finding_kind,
        coalesce(r.technique_id, ''),
        r.assessment,
        r.confidence,
        r.action,
        r.target,
        r.mode,
        r.outcome,
        r.reason,
        r.detail::text
    )
$$;

CREATE FUNCTION chest.seal_row() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    previous char(64);
BEGIN
    -- Serialise writers so two concurrent inserts cannot claim the same
    -- predecessor and fork the chain.
    PERFORM pg_advisory_xact_lock(hashtext('chest.actions'));

    SELECT row_hash INTO previous FROM chest.actions ORDER BY id DESC LIMIT 1;
    IF previous IS NULL THEN
        previous := repeat('0', 64);
    END IF;

    NEW.prev_hash := previous;
    NEW.row_hash := encode(
        digest(previous || chest.row_payload(NEW), 'sha256'), 'hex');
    RETURN NEW;
END;
$$;

CREATE FUNCTION chest.refuse_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'chest.actions is append only: % refused', TG_OP;
END;
$$;

CREATE TRIGGER actions_seal
    BEFORE INSERT ON chest.actions
    FOR EACH ROW EXECUTE FUNCTION chest.seal_row();

CREATE TRIGGER actions_no_change
    BEFORE UPDATE OR DELETE ON chest.actions
    FOR EACH ROW EXECUTE FUNCTION chest.refuse_change();

CREATE TRIGGER actions_no_truncate
    BEFORE TRUNCATE ON chest.actions
    FOR EACH STATEMENT EXECUTE FUNCTION chest.refuse_change();

-- Recomputes the whole chain from the first row and reports the first
-- inconsistency it finds. A removed row breaks the arithmetic, not just a rule.
CREATE FUNCTION chest.verify_chain()
RETURNS TABLE (rows_checked bigint, broken_at bigint, note text)
LANGUAGE plpgsql AS $$
DECLARE
    r        chest.actions;
    previous char(64) := repeat('0', 64);
    seen     bigint := 0;
BEGIN
    FOR r IN SELECT * FROM chest.actions ORDER BY id LOOP
        seen := seen + 1;
        IF r.prev_hash <> previous THEN
            RETURN QUERY SELECT seen, r.id,
                'prev_hash does not match the row before it'::text;
            RETURN;
        END IF;
        IF r.row_hash <> encode(
            digest(previous || chest.row_payload(r), 'sha256'), 'hex') THEN
            RETURN QUERY SELECT seen, r.id,
                'row_hash does not match the row contents'::text;
            RETURN;
        END IF;
        previous := r.row_hash;
    END LOOP;
    RETURN QUERY SELECT seen, NULL::bigint, 'chain intact'::text;
END;
$$;

CREATE INDEX actions_principal_idx
    ON chest.actions (principal, recorded_at DESC);
CREATE INDEX actions_run_idx
    ON chest.actions (run_id);

-- The Responder connects as this role. It can add to history and read it.
-- It cannot rewrite it, and neither can anything that steals its credentials.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'chest_writer') THEN
        CREATE ROLE chest_writer LOGIN;
    END IF;
END
$$;
GRANT USAGE ON SCHEMA chest TO chest_writer;
GRANT INSERT, SELECT ON chest.actions TO chest_writer;
GRANT EXECUTE ON FUNCTION chest.verify_chain() TO chest_writer;
REVOKE UPDATE, DELETE, TRUNCATE ON chest.actions FROM chest_writer;

COMMIT;