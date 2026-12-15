-- Same as 01 at the V2023 snapshot (the vintage rule: the last snapshot at or before
-- 2023-12-31 is 2023-12-25 21:01:28.602414 UTC).

SELECT
  Name AS package_raw,
  LOWER(REGEXP_REPLACE(Name, r'[-_.]+', '-')) AS package,
  COUNT(DISTINCT IF(MinimumDepth = 1, Dependent.Name, NULL)) AS n_dependents_direct,
  COUNT(DISTINCT Dependent.Name) AS n_dependents_transitive,
  TIMESTAMP('2023-12-25 21:01:28.602414 UTC') AS snapshot_at
FROM `bigquery-public-data.deps_dev_v1.Dependents`
WHERE SnapshotAt = TIMESTAMP('2023-12-25 21:01:28.602414 UTC')
  AND System = 'PYPI'
  AND Dependent.System = 'PYPI'
  AND DependentIsHighestReleaseWithResolution
GROUP BY Name;
