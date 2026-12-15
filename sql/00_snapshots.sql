-- Lists every snapshot time deps.dev keeps.
-- Tiny query. Tells whether a snapshot at or before V2023 (2023-12-31) exists.
SELECT Time
FROM `bigquery-public-data.deps_dev_v1.Snapshots`
ORDER BY Time;
