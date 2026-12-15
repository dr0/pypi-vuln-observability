# Clone the GitHub Advisory Database with full history, and check out the commit that docs/DOWNLOADS.md names.
#
# Run:   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\01_clone_advisories.ps1
# Check: ... -File scripts\01_clone_advisories.ps1 --check
#        (verifies results\cutoff_dates.json against the clone; no network, no writes)
# Force: ... -File scripts\01_clone_advisories.ps1 --force
#        (rewrites results\cutoff_dates.json from the existing clone; it never deletes
#         or re-clones)
#
# Writes: <data>\raw\advisory-database (clone); <data> is $env:STUDY_DATA, by default data\ beside the repository
#         results\cutoff_dates.json (keys advisory_database and vintages)

$ErrorActionPreference = 'Stop'
$Check = $args -contains '--check'
$Force = $args -contains '--force'

$Repo     = Split-Path -Parent $PSScriptRoot   # the repository, from this script's folder
$Data     = if ($env:STUDY_DATA) { $env:STUDY_DATA } else { Join-Path (Split-Path -Parent $Repo) 'data' }
$Raw      = Join-Path $Data 'raw'
$Clone    = Join-Path $Raw 'advisory-database'
$Url      = 'https://github.com/github/advisory-database'
$Commit   = '3164a5cac5bfb6c213036b8a7652538472d13b7b'   # the snapshot docs/DOWNLOADS.md names (U01)
$Vintages = Join-Path $Repo 'results\cutoff_dates.json'
$StopBytes = 25GB

function Get-FreeBytes { (Get-PSDrive -Name (Split-Path -Qualifier $Raw).TrimEnd(':')).Free }
function Get-DirBytes($p) {
    $s = (Get-ChildItem -LiteralPath $p -Recurse -Force -File -ErrorAction Stop | Measure-Object -Property Length -Sum).Sum
    if ($s -eq $null) { 0 } else { [int64]$s }
}
function Stop-Step($msg) { Write-Host "STOP: $msg"; exit 2 }

function Get-CloneFacts {
    $head = (git -C $Clone rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0) { Stop-Step 'git rev-parse failed' }
    $headTime = (git -C $Clone show -s --format=%cI HEAD).Trim()
    $branch = (git -C $Clone rev-parse --abbrev-ref HEAD).Trim()
    $nCommits = [int64]((git -C $Clone rev-list --count HEAD).Trim())
    $rev = @(git -C $Clone ls-tree -r --name-only HEAD -- advisories/github-reviewed)
    if ($LASTEXITCODE -ne 0) { Stop-Step 'git ls-tree failed (reviewed)' }
    $unr = @(git -C $Clone ls-tree -r --name-only HEAD -- advisories/unreviewed)
    if ($LASTEXITCODE -ne 0) { Stop-Step 'git ls-tree failed (unreviewed)' }
    $revJson = @($rev | Where-Object { $_ -like '*.json' }).Count
    $unrJson = @($unr | Where-Object { $_ -like '*.json' }).Count
    [ordered]@{
        url = $Url
        head_sha = $head
        head_commit_time = $headTime
        branch = $branch
        n_commits_head = $nCommits
        files_github_reviewed = $rev.Count
        files_unreviewed = $unr.Count
        json_files_github_reviewed = $revJson
        json_files_unreviewed = $unrJson
    }
}

$failures = 0
$bytesWritten = [int64]0

if ($Check) {
    if (-not (Test-Path -LiteralPath $Clone)) { Stop-Step "clone missing: $Clone" }
    if (-not (Test-Path -LiteralPath $Vintages)) { Stop-Step "missing $Vintages" }
    $v = (Get-Content -LiteralPath $Vintages -Raw | ConvertFrom-Json).advisory_database
    $f = Get-CloneFacts
    foreach ($k in @('head_sha','files_github_reviewed','files_unreviewed','json_files_github_reviewed','json_files_unreviewed')) {
        if ([string]$v.$k -ne [string]$f[$k]) { Write-Host "MISMATCH $k vintages=$($v.$k) clone=$($f[$k])"; $failures++ }
        else { Write-Host "ok $k = $($f[$k])" }
    }
    Write-Host "checks failed: $failures"
    Write-Host "bytes written: 0 B"
    Write-Host ("free disk on {2} {0:N0} B ({1:N1} GB)" -f (Get-FreeBytes), ((Get-FreeBytes)/1e9), (Split-Path -Qualifier $Raw))
    if ($failures -gt 0) { exit 2 } else { exit 0 }
}

$freeBefore = Get-FreeBytes
Write-Host ("free disk before: {0:N0} B" -f $freeBefore)

if (Test-Path -LiteralPath $Clone) {
    if (-not $Force) { Stop-Step "clone already exists at $Clone; use --check, or --force to rewrite cutoff_dates.json from it" }
    Write-Host "clone exists; --force rewrites cutoff_dates.json from it without re-cloning"
    $cloneDate = (Get-Item -LiteralPath (Join-Path $Clone '.git')).CreationTimeUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
} else {
    if ($freeBefore -lt (30GB)) { Stop-Step 'free disk under 30 GB' }
    $cloneDate = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    Write-Host "cloning $Url (full history, no filter) into $Clone at $cloneDate"
    # full history: no --depth, no --filter, no --single-branch restriction beyond the default
    $ErrorActionPreference = 'Continue'   # git writes progress to stderr
    git -c core.longpaths=true clone $Url $Clone
    $cloneExit = $LASTEXITCODE
    if ($cloneExit -eq 0) {
        git -C $Clone -c advice.detachedHead=false checkout --detach $Commit
        $checkoutExit = $LASTEXITCODE
    }
    $ErrorActionPreference = 'Stop'
    if ($cloneExit -ne 0) { Stop-Step "git clone failed with exit code $cloneExit" }
    if ($checkoutExit -ne 0) { Stop-Step "git checkout --detach $Commit failed with exit code $checkoutExit" }
    Write-Host ("checked out commit: {0}" -f (git -C $Clone rev-parse HEAD).Trim())
    $isShallow = (git -C $Clone rev-parse --is-shallow-repository).Trim()
    if ($isShallow -ne 'false') { Write-Host "FAIL clone is shallow"; $failures++ }
    $promisor = (git -C $Clone config --get remote.origin.promisor)
    if ($promisor) { Write-Host "FAIL clone is a partial (filtered) clone"; $failures++ }
    $bytesWritten = Get-DirBytes $Clone
    if ($bytesWritten -gt $StopBytes) { Write-Host "FAIL clone exceeds 25 GB"; $failures++ }
}

$facts = Get-CloneFacts
$facts['clone_date_utc'] = $cloneDate
$facts['clone_path'] = $Clone
$facts['full_history'] = $true

$all = [ordered]@{}
if (Test-Path -LiteralPath $Vintages) {
    $old = Get-Content -LiteralPath $Vintages -Raw | ConvertFrom-Json
    foreach ($p in $old.PSObject.Properties) { $all[$p.Name] = $p.Value }
}
$all['vintages'] = [ordered]@{ V2023 = '2023-12-31T23:59:59Z'; V2026 = '2026-10-31T23:59:59Z' }
$all['advisory_database'] = $facts
$json = $all | ConvertTo-Json -Depth 6
[System.IO.File]::WriteAllText($Vintages, $json + "`n", (New-Object System.Text.UTF8Encoding($false)))
$bytesWritten += (Get-Item -LiteralPath $Vintages).Length

foreach ($k in $facts.Keys) { Write-Host ("{0}: {1}" -f $k, $facts[$k]) }
if ($facts['files_github_reviewed'] -eq 0) { Write-Host 'FAIL no files under advisories/github-reviewed'; $failures++ }
if ($facts['files_unreviewed'] -eq 0) { Write-Host 'FAIL no files under advisories/unreviewed'; $failures++ }

Write-Host "checks failed: $failures"
Write-Host ("bytes written: {0:N0} B ({1:N3} GB)" -f $bytesWritten, ($bytesWritten/1e9))
Write-Host ("free disk on {2} {0:N0} B ({1:N1} GB)" -f (Get-FreeBytes), ((Get-FreeBytes)/1e9), (Split-Path -Qualifier $Raw))
if ($failures -gt 0) { exit 2 }
exit 0
