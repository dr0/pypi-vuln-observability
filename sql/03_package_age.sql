-- First upload time of every PyPI package (age: never
-- examined requires at least five years since first release). Reads two columns of
-- distribution_metadata. Check the dry-run estimate first.
SELECT
  LOWER(REGEXP_REPLACE(name, r'[-_.]+', '-')) AS package,
  MIN(upload_time) AS first_upload_time,
  MAX(upload_time) AS last_upload_time,
  COUNT(DISTINCT version) AS n_versions
FROM `bigquery-public-data.pypi.distribution_metadata`
GROUP BY package;
