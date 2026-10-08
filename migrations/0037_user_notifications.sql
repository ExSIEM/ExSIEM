-- Personal inbox (server/userNotifications.ts): one row per thing that happened
-- TO a user — a case or offense assigned to them, an answer to an information
-- request they raised, a case of theirs about to breach or breaching its SLA.
-- Before this table the top-bar bell was a link to the offense queue with a dot
-- when ANY active offense existed; nothing anywhere told an analyst that a case
-- had been handed to them.
--
-- The managed-upgrade path. Fresh installs get the table from shared/schema.ts
-- via db:push and a restarting worker from ensureUserNotificationsSchema() at
-- boot; all three carry the same column and index names so db:push has nothing
-- left to add or drop afterwards.
--
-- (user_id, dedupe_key) is UNIQUE and that is the whole dedupe mechanism: the
-- producer names the event it is announcing and a second announcement of the
-- same event to the same person cannot insert a second row. Indexes stay plain
-- (not CONCURRENTLY) because this file creates the table they index.
-- Column, index and constraint names match shared/schema.ts and
-- ensureUserNotificationsSchema() in server/userNotifications.ts exactly.
CREATE TABLE IF NOT EXISTS user_notifications (
  id          varchar PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   varchar,
  user_id     varchar NOT NULL,
  kind        text NOT NULL,
  title       text NOT NULL,
  body        text,
  href        text,
  dedupe_key  text NOT NULL,
  read_at     timestamp,
  created_at  timestamp NOT NULL DEFAULT now(),
  -- Named as drizzle names them, so a db:push after this file finds the
  -- constraints it expects instead of proposing to drop and recreate them.
  CONSTRAINT user_notifications_tenant_id_tenants_id_fk FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  CONSTRAINT user_notifications_user_id_users_id_fk FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS user_notifications_user_dedupe_uniq ON user_notifications (user_id, dedupe_key);
CREATE INDEX IF NOT EXISTS idx_user_notifications_user_created ON user_notifications (user_id, created_at);
