-- Releases of the affected packages from the PyPI public dataset,
-- the second source for releases_pypi_api (two sources of one quantity).
-- Needs the table study.affected_packages (one column, package: the affected packages), uploaded before this query
-- runs.

-- upload_time is the earliest file of the release. Yanked status is not in this dataset;
-- releases_pypi_api carries it.
SELECT
  LOWER(REGEXP_REPLACE(d.name, r'[-_.]+', '-')) AS package,
  STRING_AGG(DISTINCT d.name, '|' ORDER BY d.name) AS package_raw,
  d.version,
  MIN(d.upload_time) AS upload_time,
  ANY_VALUE(d.requires_python) AS requires_python,
  COUNT(*) AS n_files
FROM `bigquery-public-data.pypi.distribution_metadata` AS d
JOIN `<your-project>.study.affected_packages` AS a
  ON LOWER(REGEXP_REPLACE(d.name, r'[-_.]+', '-')) = a.package
GROUP BY package, d.version;
