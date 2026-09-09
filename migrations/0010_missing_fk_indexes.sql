-- Add missing FK indexes that were absent from initial schema generation.
-- These cover join-heavy tables used in offense management, case notes, AI model
-- configuration, and agent activity reporting.

-- log_offense_mapping: core join table — both FK columns queried heavily
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_log_offense_mapping_log     ON log_offense_mapping(log_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_log_offense_mapping_offense ON log_offense_mapping(offense_id);

-- offense_activities: timeline lookup always filters by offense_id
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_offense_activities_offense ON offense_activities(offense_id);

-- offense_notes: note listing always filters by offense_id
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_offense_notes_offense ON offense_notes(offense_id);

-- note_attachments: attachment listing filters by note_id and offense_id
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_note_attachments_note    ON note_attachments(note_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_note_attachments_offense ON note_attachments(offense_id);

-- model_configurations: config lookup always filters by model_id
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_model_configurations_model ON model_configurations(model_id);

-- model_artifacts: artifact listing always filters by model_id
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_model_artifacts_model ON model_artifacts(model_id);

-- agent_activity: activity lookup always filters by agent_id (+ composite for time-range queries)
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_agent_activity_agent    ON agent_activity(agent_id);
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_agent_activity_agent_ts ON agent_activity(agent_id, timestamp DESC);
