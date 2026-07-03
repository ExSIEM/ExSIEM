-- Application-dependency + Windows-update vulnerability findings (Wave 2b).
-- `package_ecosystem` records the OSV ecosystem a finding came from
-- (e.g. "Ubuntu:22.04", "npm", "PyPI", "windows-update"). Reconcile is
-- namespaced by the existing `source` column so an OS-package scan never
-- resolves an app-dependency (or missing-KB) finding and vice-versa.

ALTER TABLE vulnerability_findings ADD COLUMN IF NOT EXISTS package_ecosystem text;
