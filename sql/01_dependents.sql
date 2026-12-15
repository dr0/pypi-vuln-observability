-- Reach of every PyPI package at the V2026 snapshot (the
-- vintage rule: the last snapshot at or before 2026-10-31 is 2026-10-26 21:00:03.696994 UTC).
-- One row per package: distinct dependent packages whose highest release with a resolved graph
-- depends on it directly (MinimumDepth = 1) and at any depth. Every package, not only the affected
-- ones, because the study ranks all packages by reach.

SELECT
  Name AS package_raw,
  LOWER(REGEXP_REPLACE(Name, r'[-_.]+', '-')) AS package,
  COUNT(DISTINCT IF(MinimumDepth = 1, Dependent.Name, NULL)) AS n_dependents_direct,
  COUNT(DISTINCT Dependent.Name) AS n_dependents_transitive,
  TIMESTAMP('2026-10-26 21:00:03.696994 UTC') AS snapshot_at
FROM `bigquery-public-data.deps_dev_v1.Dependents`
WHERE SnapshotAt = TIMESTAMP('2026-10-26 21:00:03.696994 UTC')
  AND System = 'PYPI'
  AND Dependent.System = 'PYPI'
  AND DependentIsHighestReleaseWithResolution
GROUP BY Name;
