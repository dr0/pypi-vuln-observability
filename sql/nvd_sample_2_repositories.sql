-- The candidate repositories for every silent material package: the home page and project URLs of each package's
-- latest file uploaded by 2026-10-31 23:59:59 UTC.
-- Input table <your-project>.study.nvd_sample_2_silent_packages: upload results/evidence/nvd_sample_2_silent_packages.csv
--   (every silent package, long or young, at or above the 90th percentile of reach at either cut-off date,
--   with the silent packages of an earlier scope and of Table 4; one PEP 503 name per line, from a step not in the release;
--   uploaded with its header line skipped, so BigQuery names its one column string_field_0, STRING).
-- Output: save as CSV to data\raw\bigquery\nvd_sample_2_repositories.csv (one line per package found; at most one per package uploaded).
-- <your-project> is the BigQuery project of whoever runs it. Run in the BigQuery console; never from a script.
WITH wanted AS (
  -- BigQuery names the uploaded list's one column string_field_0.
  SELECT DISTINCT LOWER(REGEXP_REPLACE(string_field_0, r'[-_.]+', '-')) AS package
  FROM `<your-project>.study.nvd_sample_2_silent_packages`
),
files AS (
  SELECT LOWER(REGEXP_REPLACE(name, r'[-_.]+', '-')) AS package, version, upload_time, home_page, project_urls
  FROM `bigquery-public-data.pypi.distribution_metadata`
  WHERE upload_time <= TIMESTAMP '2026-10-31 23:59:59 UTC'
    AND LOWER(REGEXP_REPLACE(name, r'[-_.]+', '-')) IN (SELECT package FROM wanted)
)
SELECT package, r.version, r.upload_time, r.home_page, r.project_urls
FROM (
  SELECT package,
         ARRAY_AGG(STRUCT(version, upload_time, home_page, ARRAY_TO_STRING(project_urls, ' | ') AS project_urls)
                   ORDER BY upload_time DESC, version DESC LIMIT 1)[OFFSET(0)] AS r
  FROM files
  GROUP BY package
)
ORDER BY package
