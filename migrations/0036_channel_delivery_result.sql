-- Notification channels remember their last REAL delivery, beside the last test.
-- A revoked Slack webhook kept a green "Last test: success" badge for ever: the
-- alert path only logged its failures (plog.warn), and the page showed the test
-- result alone. The delivery block now records each channel's outcome here
-- (server/notificationDeliveryOutcome.ts) and the page shows it on the card.
-- IF NOT EXISTS throughout: db:push creates them on a fresh install, this file
-- on a managed upgrade, and server/index.ts at boot for a restarted worker.
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS last_delivery_at timestamp;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS last_delivery_ok boolean;
ALTER TABLE notification_channels ADD COLUMN IF NOT EXISTS last_delivery_error text;
