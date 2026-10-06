-- A hunt run records WHY it produced nothing (server/huntWorkbenchRoutes.ts).
-- executeExQL returns { success:false, error } rather than throwing, and both
-- run paths caught only throws: a refused query was stored as result_count 0
-- and read back as a clean "0 events", with the alert threshold checked
-- against that 0. The run now stores the engine's refusal here.
-- IF NOT EXISTS: db:push creates it on a fresh install, this file on a managed
-- upgrade, and the route's own lazy ensure for a worker restarted before either.
ALTER TABLE hunt_results ADD COLUMN IF NOT EXISTS error text;
