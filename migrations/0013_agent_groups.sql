-- Fleet ergonomics: agent groups with shared config templates.
--
-- An agent group carries a PARTIAL agent-config template. A member agent's
-- effective config is the group template deep-merged with the agent's own
-- config overrides (agent-specific wins). Bumping the group's config_updated_at
-- makes every member re-pull on its next heartbeat.

CREATE TABLE IF NOT EXISTS agent_groups (
  id                varchar PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id         varchar NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  name              text NOT NULL,
  description       text,
  config            jsonb NOT NULL DEFAULT '{}'::jsonb,
  config_updated_at timestamp DEFAULT now(),
  created_by        varchar REFERENCES users(id),
  created_at        timestamp DEFAULT now(),
  updated_at        timestamp DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_agent_groups_tenant ON agent_groups (tenant_id);
CREATE UNIQUE INDEX IF NOT EXISTS agent_groups_tenant_name_unique ON agent_groups (tenant_id, name);

-- Optional membership. ON DELETE SET NULL: deleting a group unassigns its
-- members, it never deletes agents.
ALTER TABLE agents ADD COLUMN IF NOT EXISTS group_id varchar
  REFERENCES agent_groups(id) ON DELETE SET NULL;

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_agents_group ON agents (group_id);
