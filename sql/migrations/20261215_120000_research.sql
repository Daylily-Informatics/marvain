-- Cursor, search and delivery projections. Typed ownership and evidence relationships live in TapDB.
CREATE TABLE public.research_positions (
    source_key uuid NOT NULL,
    lane text NOT NULL CHECK (lane IN ('history', 'changes')),
    position uuid NOT NULL,
    cursor_value text,
    pages bigint NOT NULL DEFAULT 0,
    finished boolean NOT NULL DEFAULT false,
    gaps jsonb NOT NULL DEFAULT '[]'::jsonb,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (source_key, lane)
);

CREATE TABLE public.research_index (
    revision_key uuid PRIMARY KEY,
    source_key uuid NOT NULL,
    origin_key uuid NOT NULL,
    source_revision text NOT NULL,
    title text NOT NULL,
    uri text NOT NULL,
    observed_at timestamptz NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    withdrawn boolean NOT NULL,
    archive_version text NOT NULL,
    metadata_bytes bigint NOT NULL,
    semantic_id text UNIQUE,
    UNIQUE (source_key, revision_key)
);

CREATE INDEX research_index_lookup ON public.research_index (source_key, origin_key, observed_at DESC, recorded_at DESC);

-- Bounded search projections retain their source partition, including while being staged.
-- A revision is visible to research only after research_index.semantic_id is published.
CREATE TABLE public.research_passages (
    source_key uuid NOT NULL,
    revision_key uuid NOT NULL,
    passage_no integer NOT NULL,
    passage text NOT NULL,
    document tsvector GENERATED ALWAYS AS (to_tsvector('english'::regconfig, passage)) STORED,
    PRIMARY KEY (source_key, revision_key, passage_no),
    FOREIGN KEY (source_key, revision_key) REFERENCES public.research_index (source_key, revision_key)
);

CREATE INDEX research_passages_terms ON public.research_passages USING gin (document);

CREATE TABLE public.research_results (
    agent_id uuid NOT NULL REFERENCES public.agents(agent_id),
    principal text NOT NULL,
    brief_id uuid NOT NULL,
    request_key uuid NOT NULL,
    archive_version text NOT NULL,
    partitions jsonb NOT NULL,
    semantic_id text UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, principal, brief_id)
);

-- One active recipient-owned instruction per agent. Retired instructions retain their receipts.
CREATE TABLE public.research_topics (
    agent_id uuid NOT NULL REFERENCES public.agents(agent_id),
    principal text NOT NULL,
    operation_id uuid NOT NULL,
    request_key uuid NOT NULL,
    archive_version text NOT NULL,
    selected jsonb NOT NULL,
    semantic_id text NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,
    stopped_at timestamptz,
    PRIMARY KEY (agent_id, principal, operation_id)
);

CREATE UNIQUE INDEX research_one_topic ON public.research_topics (agent_id, principal) WHERE stopped_at IS NULL;
