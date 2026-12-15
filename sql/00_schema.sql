-- Column names and types of the five tables the study reads.
-- Tiny query. Save the result as CSV: data\raw\bigquery\schema.csv
SELECT table_name, column_name, data_type
FROM `bigquery-public-data.deps_dev_v1.INFORMATION_SCHEMA.COLUMNS`
WHERE table_name IN ('DependentsLatest', 'Dependents', 'Snapshots', 'PackageVersionsLatest')
UNION ALL
SELECT table_name, column_name, data_type
FROM `bigquery-public-data.pypi.INFORMATION_SCHEMA.COLUMNS`
WHERE table_name = 'distribution_metadata'
ORDER BY table_name, column_name;
