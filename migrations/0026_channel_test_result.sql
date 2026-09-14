-- Notification channels remember their last send test (server/readiness.ts).
-- A channel that has never passed a test is not verified alert delivery,
-- however it is configured; the readiness model reads these three columns.
-- IF NOT EXISTS throughout: db:push creates them on a fresh install, this file
-- on a managed upgrade, and server/index.ts at boot for a restarted worker.
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS last_test_at timestamp;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS last_test_ok boolean;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS last_test_error text;
