-- Version-aware reach. For each affected PyPI package, the dependents at the V2026
-- snapshot counted per version of the package they resolve, so that reach can be counted over the versions an
-- advisory affects. Same snapshot and rules as sql/01_dependents.sql (highest release with a resolution).
-- Needs the table study.affected_packages. Check the dry-run estimate first.
-- Save as BigQuery table study.version_reach_2026, then CSV to <data>\raw\bigquery\version_reach_2026.csv.
SELECT
  LOWER(REGEXP_REPLACE(d.Name, r'[-_.]+', '-')) AS package,
  d.Version AS resolved_version,
  COUNT(DISTINCT IF(d.MinimumDepth = 1, d.Dependent.Name, NULL)) AS n_dependents_direct,
  COUNT(DISTINCT d.Dependent.Name) AS n_dependents_transitive,
  TIMESTAMP('2026-10-26 21:00:03.696994 UTC') AS snapshot_at
FROM `bigquery-public-data.deps_dev_v1.Dependents` AS d
JOIN `<your-project>.study.affected_packages` AS a
  ON LOWER(REGEXP_REPLACE(d.Name, r'[-_.]+', '-')) = a.package
WHERE d.SnapshotAt = TIMESTAMP('2026-10-26 21:00:03.696994 UTC')
  AND d.System = 'PYPI'
  AND d.Dependent.System = 'PYPI'
  AND d.DependentIsHighestReleaseWithResolution
GROUP BY package, resolved_version;
