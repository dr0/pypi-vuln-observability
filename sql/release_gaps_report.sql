-- Package names with a gap of more than three years between releases.
-- Source: bigquery-public-data.pypi.distribution_metadata (keeps rows of deleted releases and projects).
-- Names normalised as in PEP 503 (lower case, runs of - _ . replaced by -).
WITH r AS (
  SELECT LOWER(REGEXP_REPLACE(name, r'[-_.]+', '-')) AS pkg, version, MIN(upload_time) AS t
  FROM `bigquery-public-data.pypi.distribution_metadata`
  GROUP BY pkg, version
), g AS (
  SELECT pkg, t, TIMESTAMP_DIFF(t, LAG(t) OVER (PARTITION BY pkg ORDER BY t), DAY) AS gap_days
  FROM r
)
SELECT pkg,
       MIN(t) AS first_upload,
       MAX(gap_days) AS max_gap_days,
       MAX(IF(gap_days > 1095, t, NULL)) AS end_of_last_long_gap,
       COUNT(*) AS releases
FROM g
GROUP BY pkg
HAVING MAX(gap_days) > 1095
