-- Verification report of a deployment (JSON VerifyReport, '' when no
-- verification ran) and whether the run was a test run (VM deleted after a
-- passing verification).

ALTER TABLE deploy_deployments ADD COLUMN verification TEXT NOT NULL DEFAULT '';
ALTER TABLE deploy_deployments ADD COLUMN test_run INTEGER NOT NULL DEFAULT 0;
