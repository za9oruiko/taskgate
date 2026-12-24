-- State of the gateway. Owned by tg_owner, used by tg_app.

CREATE TABLE agents (
    name text PRIMARY KEY,
    enabled boolean NOT NULL DEFAULT true
);

-- One task is one piece of work a person gave to one agent. Rights belong to the task.
CREATE TABLE tasks (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    handle_hash bytea NOT NULL UNIQUE,
    agent text NOT NULL REFERENCES agents,
    purpose text NOT NULL,
    scope jsonb NOT NULL,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'suspended', 'closed')),
    labels text[] NOT NULL DEFAULT '{}',
    denials integer NOT NULL DEFAULT 0
);

CREATE TABLE calls (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id uuid NOT NULL REFERENCES tasks,
    agent text NOT NULL,
    tool text NOT NULL,
    is_write boolean NOT NULL,
    args jsonb NOT NULL,
    args_hash text NOT NULL,
    amount_cents bigint NOT NULL DEFAULT 0,
    state text NOT NULL CHECK (state IN (
        'waiting', 'running', 'done',
        'denied', 'rejected', 'expired', 'failed', 'unknown')),
    reasons text[] NOT NULL DEFAULT '{}',
    policy text NOT NULL,
    result jsonb,
    decided_by text,
    decided_at timestamptz,
    attempts integer NOT NULL DEFAULT 0,
    lease_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz
);

-- The same change is asked for once per task. A repeated request gets the first answer,
-- also after a person said no.
CREATE UNIQUE INDEX calls_once ON calls (task_id, tool, args_hash)
    WHERE is_write AND state NOT IN ('denied', 'expired', 'failed');
CREATE INDEX calls_recent ON calls (agent, created_at);
CREATE INDEX calls_open ON calls (state) WHERE state IN ('waiting', 'running');

-- What a person approved is what runs. Holds even if the application has a bug.
CREATE FUNCTION guard_call() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.id, NEW.task_id, NEW.agent, NEW.tool, NEW.is_write, NEW.args, NEW.args_hash, NEW.amount_cents)
       IS DISTINCT FROM
       (OLD.id, OLD.task_id, OLD.agent, OLD.tool, OLD.is_write, OLD.args, OLD.args_hash, OLD.amount_cents) THEN
        RAISE EXCEPTION 'a recorded call cannot be changed';
    END IF;
    IF NEW.state <> OLD.state AND NOT (OLD.state, NEW.state) IN (
        ('waiting', 'running'), ('waiting', 'rejected'), ('waiting', 'expired'), ('waiting', 'denied'),
        ('running', 'done'), ('running', 'failed'), ('running', 'unknown')) THEN
        RAISE EXCEPTION 'call cannot go from % to %', OLD.state, NEW.state;
    END IF;
    IF NEW.state = 'running' AND OLD.state = 'waiting' AND (
        NEW.decided_by IS NULL
        OR NEW.decided_by = (SELECT created_by FROM tasks WHERE id = NEW.task_id)) THEN
        RAISE EXCEPTION 'the person who created the task cannot approve its calls';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER guard_call BEFORE UPDATE ON calls FOR EACH ROW EXECUTE FUNCTION guard_call();

-- Browser sessions of people. Only hashes of the cookies are stored.
CREATE TABLE logins (
    state_hash bytea PRIMARY KEY,
    browser_hash bytea NOT NULL,
    verifier text NOT NULL,
    nonce text NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE TABLE sessions (
    id_hash bytea PRIMARY KEY,
    username text NOT NULL,
    roles text[] NOT NULL,
    expires_at timestamptz NOT NULL,
    id_token text NOT NULL  -- Names the sign-in that Keycloak has to end at sign-out
);

-- Append-only log. Every entry carries the hash of the one before it.
CREATE TABLE audit (
    seq bigint PRIMARY KEY,
    entry text NOT NULL,
    prev bytea NOT NULL,
    hash bytea NOT NULL
);

CREATE FUNCTION audit_append(kind text, actor text, task uuid, call uuid, body jsonb) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    last public.audit;
    entry text;
    number bigint;
BEGIN
    -- One writer at a time, until its transaction ends: no gaps and no forks.
    PERFORM pg_advisory_xact_lock(1952541547);
    SELECT * INTO last FROM public.audit ORDER BY seq DESC LIMIT 1;
    number := coalesce(last.seq, 0) + 1;
    entry := json_build_object('seq', number, 'at', to_char(clock_timestamp() AT TIME ZONE 'UTC',
        'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), 'kind', kind, 'actor', actor, 'task', task, 'call', call, 'body', body)::text;
    INSERT INTO public.audit VALUES (number, entry, coalesce(last.hash, '\x'),
        sha256(coalesce(last.hash, '\x') || convert_to(entry, 'UTF8')));
    RETURN number;
END $$;

REVOKE ALL ON FUNCTION audit_append FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit_append TO tg_app;
GRANT SELECT ON audit TO tg_app;
GRANT SELECT, UPDATE ON agents TO tg_app;
GRANT SELECT, INSERT, UPDATE ON tasks, calls TO tg_app;
GRANT SELECT, INSERT, DELETE ON logins, sessions TO tg_app;

INSERT INTO agents (name) VALUES ('support-agent'), ('analyst-agent'), ('engineering-agent');
