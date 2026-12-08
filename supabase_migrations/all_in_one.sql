-- ===== 001_vector_store.sql =====
-- Supabase pgvector setup for PolicyDecoder
-- run this ONCE in supabase SQL editor before any ingestion
-- Embedding dimension: 768 (BAAI/bge-large-en-v1.5 via sentence-transformers)
-- To switch to Jina v3 (1024-dim) later:
--   ALTER TABLE policy_chunks ALTER COLUMN embedding TYPE vector(1024);
-- To switch to OpenAI (1536-dim) later:
--   ALTER TABLE policy_chunks ALTER COLUMN embedding TYPE vector(1536);

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS policy_chunks (
    id          bigserial       PRIMARY KEY,
    content     text            NOT NULL,
    metadata    jsonb           NOT NULL DEFAULT '{}'::jsonb,
    embedding   vector(768)    NOT NULL,
    created_at  timestamptz     NOT NULL DEFAULT now()
);

-- hnsw index for fast ANN search
CREATE INDEX IF NOT EXISTS policy_chunks_embedding_hnsw_idx
    ON policy_chunks
    USING hnsw (embedding vector_cosine_ops)
    WITH (m = 16, ef_construction = 64);

-- gin index on metadata for jsonb filtering (policy_id etc)
CREATE INDEX IF NOT EXISTS policy_chunks_metadata_gin_idx
    ON policy_chunks
    USING gin (metadata);

-- rpc function that langchain calls for similarity search
-- filters by metadata containment (@>) then orders by cosine distance
CREATE OR REPLACE FUNCTION match_policy_chunks(
    query_embedding  vector(768),
    match_count      int,
    filter           jsonb DEFAULT '{}'::jsonb
)
RETURNS TABLE (
    id          bigint,
    content     text,
    metadata    jsonb,
    similarity  float
)
LANGUAGE plpgsql
AS $$
BEGIN
    RETURN QUERY
    SELECT
        pc.id,
        pc.content,
        pc.metadata,
        (1 - (pc.embedding <=> query_embedding))::float AS similarity
    FROM policy_chunks pc
    WHERE pc.metadata @> filter
    ORDER BY pc.embedding <=> query_embedding
    LIMIT match_count;
END;
$$;

-- ===== 002_policy_summaries.sql =====
-- Migration: Create the policy_summaries table
-- Run this manually in the Supabase SQL editor before using the summary endpoint.

CREATE TABLE policy_summaries (
  policy_id TEXT PRIMARY KEY,
  summary JSONB NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

-- ===== 003_users.sql =====
CREATE TABLE public.users (
  id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  name TEXT,
  created_at TIMESTAMPTZ DEFAULT now()
);

-- ===== 004_policies.sql =====
CREATE TABLE policies (
  id           UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id      UUID REFERENCES users(id) ON DELETE CASCADE,
  policy_id    TEXT UNIQUE NOT NULL,       -- same policy_id used in Python RAG
  filename     TEXT NOT NULL,              -- original PDF filename
  storage_path TEXT NOT NULL,              -- path in Supabase Storage bucket
  storage_url  TEXT NOT NULL,              -- public/signed URL
  status       TEXT DEFAULT 'processing',  -- processing | ready | failed
  chunk_count  INT DEFAULT 0,
  created_at   TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX idx_policies_user_id  ON policies(user_id);
CREATE INDEX idx_policies_policy_id ON policies(policy_id);

-- ===== 005_chat_history.sql =====
CREATE TABLE chat_history (
  id           UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  user_id      UUID REFERENCES users(id) ON DELETE CASCADE,
  policy_id    TEXT NOT NULL,
  question     TEXT NOT NULL,
  answer       TEXT NOT NULL,
  sources      JSONB DEFAULT '[]',
  source_count INT DEFAULT 0,
  created_at   TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX idx_chat_history_user_id   ON chat_history(user_id);
CREATE INDEX idx_chat_history_policy_id ON chat_history(policy_id);

-- ===== 006_password_reset_codes.sql =====
-- Password reset codes for the forgot-password flow
CREATE TABLE IF NOT EXISTS password_reset_codes (
  id          UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  email       TEXT NOT NULL,
  code        TEXT NOT NULL,
  expires_at  TIMESTAMPTZ NOT NULL,
  used        BOOLEAN DEFAULT false,
  created_at  TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX idx_reset_codes_email ON password_reset_codes(email);
CREATE INDEX idx_reset_codes_code  ON password_reset_codes(code);

-- ===== 007_hardening.sql =====
-- 007: hardening
-- Run in the Supabase SQL editor after 001–006.

-- Brute-force protection for password reset codes (codes are now stored as keyed hashes)
ALTER TABLE password_reset_codes ADD COLUMN IF NOT EXISTS attempts INT NOT NULL DEFAULT 0;
DROP INDEX IF EXISTS idx_reset_codes_code;
CREATE INDEX IF NOT EXISTS idx_reset_codes_email_created ON password_reset_codes(email, created_at DESC);

-- Ownership check in the Node API filters on user_id/policy_id, summaries on policy_id
CREATE INDEX IF NOT EXISTS idx_policies_user_policy ON policies(user_id, policy_id);

-- Lock the tables down. The Node/Python services use the service_role key (bypasses RLS),
-- so enabling RLS with no policies blocks any access made with the public anon key.
ALTER TABLE users                 ENABLE ROW LEVEL SECURITY;
ALTER TABLE policies              ENABLE ROW LEVEL SECURITY;
ALTER TABLE chat_history          ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_summaries      ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_chunks         ENABLE ROW LEVEL SECURITY;
ALTER TABLE password_reset_codes  ENABLE ROW LEVEL SECURITY;

-- Failed-state support
ALTER TABLE policies DROP CONSTRAINT IF EXISTS policies_status_check;
ALTER TABLE policies ADD CONSTRAINT policies_status_check CHECK (status IN ('processing','ready','failed'));

-- ===== 008_job_queue_and_vector_scaling.sql =====
-- 008: durable ingest job queue + scalable, exact per-policy vector search
-- Run in the Supabase SQL editor after 001–007.

-- ------------------------------------------------------------------
-- 1. policies table doubles as the ingest job queue (no Redis needed for durability)
--    status: queued -> processing -> ready | failed
-- ------------------------------------------------------------------
ALTER TABLE policies ADD COLUMN IF NOT EXISTS progress    INT         NOT NULL DEFAULT 0;
ALTER TABLE policies ADD COLUMN IF NOT EXISTS message     TEXT;
ALTER TABLE policies ADD COLUMN IF NOT EXISTS attempts    INT         NOT NULL DEFAULT 0;
ALTER TABLE policies ADD COLUMN IF NOT EXISTS locked_at   TIMESTAMPTZ;
ALTER TABLE policies ADD COLUMN IF NOT EXISTS error       TEXT;
ALTER TABLE policies ADD COLUMN IF NOT EXISTS upload_key  TEXT;
ALTER TABLE policies ADD COLUMN IF NOT EXISTS updated_at  TIMESTAMPTZ NOT NULL DEFAULT now();

-- signed URLs are now generated on demand (short-lived) instead of stored for a year
ALTER TABLE policies ALTER COLUMN storage_url DROP NOT NULL;

ALTER TABLE policies DROP CONSTRAINT IF EXISTS policies_status_check;
ALTER TABLE policies ADD CONSTRAINT policies_status_check
  CHECK (status IN ('queued','processing','ready','failed'));

-- Idempotent uploads: the same client-generated key can't create two policies for a user
CREATE UNIQUE INDEX IF NOT EXISTS uq_policies_user_upload_key
  ON policies(user_id, upload_key) WHERE upload_key IS NOT NULL;

-- Workers only ever scan the small set of unfinished jobs
CREATE INDEX IF NOT EXISTS idx_policies_queue
  ON policies(status, created_at) WHERE status IN ('queued','processing');

-- Atomically claim one job. FOR UPDATE SKIP LOCKED lets any number of workers run
-- in parallel without ever picking the same job. Jobs whose worker died (stale lock)
-- are re-claimed, up to p_max_attempts times, then marked failed.
CREATE OR REPLACE FUNCTION claim_ingest_job(
  p_stale_after  interval DEFAULT '10 minutes',
  p_max_attempts int      DEFAULT 3
)
RETURNS TABLE (job_policy_id text, job_storage_path text, job_attempts int)
LANGUAGE plpgsql
AS $$
BEGIN
  UPDATE policies
     SET status = 'failed',
         message = 'Processing failed after several attempts',
         locked_at = NULL,
         updated_at = now()
   WHERE status = 'processing'
     AND locked_at < now() - p_stale_after
     AND attempts >= p_max_attempts;

  RETURN QUERY
  WITH next AS (
    SELECT p.id
      FROM policies p
     WHERE p.status = 'queued'
        OR (p.status = 'processing'
            AND p.locked_at < now() - p_stale_after
            AND p.attempts < p_max_attempts)
     ORDER BY p.created_at
       FOR UPDATE SKIP LOCKED
     LIMIT 1
  )
  UPDATE policies p
     SET status     = 'processing',
         locked_at  = now(),
         attempts   = p.attempts + 1,
         progress   = GREATEST(p.progress, 1),
         message    = 'Starting...',
         updated_at = now()
    FROM next
   WHERE p.id = next.id
  RETURNING p.policy_id, p.storage_path, p.attempts;
END;
$$;

REVOKE ALL ON FUNCTION claim_ingest_job(interval, int) FROM PUBLIC, anon, authenticated;

-- ------------------------------------------------------------------
-- 2. Vector search that stays exact and fast as the table grows
--    The old function filtered on jsonb AFTER the HNSW scan, so with many users'
--    policies in one table a selective filter could return too few (or zero) rows.
--    Here the policy's rows are selected first (btree), then ranked exactly.
-- ------------------------------------------------------------------
ALTER TABLE policy_chunks
  ADD COLUMN IF NOT EXISTS policy_id TEXT GENERATED ALWAYS AS (metadata->>'policy_id') STORED;

CREATE INDEX IF NOT EXISTS idx_policy_chunks_policy_id ON policy_chunks(policy_id);

CREATE OR REPLACE FUNCTION match_policy_chunks_v2(
  query_embedding vector(768),
  p_policy_id     text,
  match_count     int DEFAULT 8
)
RETURNS TABLE (id bigint, content text, metadata jsonb, similarity float)
LANGUAGE sql STABLE
AS $$
  WITH scoped AS MATERIALIZED (
    SELECT pc.id, pc.content, pc.metadata, pc.embedding
      FROM policy_chunks pc
     WHERE pc.policy_id = p_policy_id
  )
  SELECT s.id, s.content, s.metadata,
         (1 - (s.embedding <=> query_embedding))::float AS similarity
    FROM scoped s
   ORDER BY s.embedding <=> query_embedding
   LIMIT match_count;
$$;

REVOKE ALL ON FUNCTION match_policy_chunks_v2(vector, text, int) FROM PUBLIC, anon, authenticated;

-- ------------------------------------------------------------------
-- 3. Misc indexes / columns
-- ------------------------------------------------------------------
-- Multi-policy chat: remember which policies a question covered
ALTER TABLE chat_history ADD COLUMN IF NOT EXISTS policy_ids JSONB;
CREATE INDEX IF NOT EXISTS idx_chat_history_user_created ON chat_history(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_chat_history_user_policy_created
  ON chat_history(user_id, policy_id, created_at DESC);

-- ===== storage bucket =====
INSERT INTO storage.buckets (id, name, public) VALUES ('policy-pdfs','policy-pdfs',false) ON CONFLICT (id) DO NOTHING;
