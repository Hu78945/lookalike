-- Idempotent: safe to run on every deploy.
DO $$ BEGIN CREATE ROLE lookalike_app NOLOGIN; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;

CREATE TABLE IF NOT EXISTS tenants (
    id           text PRIMARY KEY,
    api_key_hash bytea NOT NULL UNIQUE          -- sha256 of the bearer token
);

-- Every registered domain ever ingested, so a brand-list change can re-check them.
CREATE TABLE IF NOT EXISTS domains (
    domain     text PRIMARY KEY,                -- registrable domain, punycode
    first_seen timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS brands (
    tenant_id text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name      text NOT NULL,
    domains   text[] NOT NULL DEFAULT '{}',     -- official domains, never flagged
    PRIMARY KEY (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS verdicts (
    tenant_id  text NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    domain     text NOT NULL REFERENCES domains(domain),
    brand      text NOT NULL,
    score      real NOT NULL,
    evidence   jsonb NOT NULL,
    checked_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, domain, brand)      -- the idempotency key
);
CREATE INDEX IF NOT EXISTS verdicts_recent ON verdicts (tenant_id, checked_at DESC);

-- Row-level security: a session sees only the tenant in app.tenant, set per
-- transaction. FORCE applies it to the table owner too; unset means no rows.
ALTER TABLE brands   ENABLE ROW LEVEL SECURITY;
ALTER TABLE brands   FORCE ROW LEVEL SECURITY;
ALTER TABLE verdicts ENABLE ROW LEVEL SECURITY;
ALTER TABLE verdicts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON brands;
CREATE POLICY tenant_isolation ON brands
    USING (tenant_id = current_setting('app.tenant', true))
    WITH CHECK (tenant_id = current_setting('app.tenant', true));
DROP POLICY IF EXISTS tenant_isolation ON verdicts;
CREATE POLICY tenant_isolation ON verdicts
    USING (tenant_id = current_setting('app.tenant', true))
    WITH CHECK (tenant_id = current_setting('app.tenant', true));

GRANT SELECT ON tenants TO lookalike_app;
GRANT SELECT, INSERT ON domains TO lookalike_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON brands, verdicts TO lookalike_app;
