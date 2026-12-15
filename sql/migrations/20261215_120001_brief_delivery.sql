-- Recipient-owned notification projections. Research and source authority stay in the archive.
CREATE TABLE public.brief_preferences (
    agent_id uuid NOT NULL REFERENCES public.agents(agent_id),
    principal text NOT NULL,
    revision bigint NOT NULL,
    settings jsonb NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, principal)
);

CREATE TABLE public.brief_inbox (
    agent_id uuid NOT NULL REFERENCES public.agents(agent_id),
    principal text NOT NULL,
    brief_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    revision bigint NOT NULL DEFAULT 0,
    read_at timestamptz,
    deferred_at timestamptz,
    deferred_until timestamptz,
    closed_at timestamptz,
    disposition text CHECK (disposition IN ('dismissed', 'completed')),
    last_offered_at timestamptz,
    PRIMARY KEY (agent_id, principal, brief_id)
);

CREATE INDEX brief_inbox_order ON public.brief_inbox (agent_id, principal, created_at DESC, brief_id DESC);

CREATE TABLE public.brief_receipts (
    agent_id uuid NOT NULL,
    principal text NOT NULL,
    brief_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    operation text NOT NULL,
    channel text CHECK (channel IN ('inbox', 'dot', 'email', 'slack', 'satellite', 'sms', 'push')),
    outcome text NOT NULL,
    reason text NOT NULL,
    provider_receipt text,
    revision bigint NOT NULL,
    preference_revision bigint,
    requested_until timestamptz,
    PRIMARY KEY (agent_id, principal, brief_id, operation_id),
    FOREIGN KEY (agent_id, principal, brief_id) REFERENCES public.brief_inbox (agent_id, principal, brief_id)
);

CREATE INDEX brief_receipts_order ON public.brief_receipts (agent_id, principal, brief_id, recorded_at DESC);
