-- Analyst feedback on what an AI AGENT RUN or an AI PLAYBOOK STEP concluded.
--
-- ai_feedback_events rated one inference event: a row the harness wrote for one
-- model call. An agent run is many calls, and a playbook's ai_triage verdict is
-- what the analyst actually judges — so a rating needs a subject of its own:
--
--   subject_type  — agent_run | ai_triage | ai_investigate
--   subject_id    — the run id, or "<executionId>:<stepIndex>" for a playbook step
--
-- Both nullable: a row carries either an inference event or a subject.
--
-- Mirrored in shared/schema.ts (aiFeedbackEvents), which drizzle-kit push
-- creates first on every deployment path; this file is for a database that
-- reaches it without a push. Re-runnable: every statement is IF NOT EXISTS.
-- No index: the table holds one row per analyst judgement, and a read is one
-- tenant's few subjects; it stays a transaction, with no concurrent build.

ALTER TABLE ai_feedback_events ADD COLUMN IF NOT EXISTS subject_type VARCHAR(40);
ALTER TABLE ai_feedback_events ADD COLUMN IF NOT EXISTS subject_id VARCHAR;
