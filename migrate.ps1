param(
    [string]$DatabaseUrl = $env:DATABASE_URL,
    [string]$EnvFile = (Join-Path $PSScriptRoot ".env")
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($DatabaseUrl)) {
    if (Test-Path -LiteralPath $EnvFile) {
        foreach ($line in Get-Content -LiteralPath $EnvFile) {
            $trimmed = $line.Trim()
            if ($trimmed -eq "" -or $trimmed.StartsWith("#")) {
                continue
            }
            if ($trimmed -match '^(?:export\s+)?DATABASE_URL\s*=\s*(.+)$') {
                $val = $Matches[1].Trim()
                if (($val.StartsWith('"') -and $val.EndsWith('"')) -or ($val.StartsWith("'") -and $val.EndsWith("'"))) {
                    $val = $val.Substring(1, $val.Length - 2)
                }
                $DatabaseUrl = $val
                break
            }
        }
    }
}

if ([string]::IsNullOrWhiteSpace($DatabaseUrl)) {
    Write-Error "DATABASE_URL is not set. Set `$env:DATABASE_URL, pass -DatabaseUrl, or define DATABASE_URL in $EnvFile."
    exit 1
}

$psqlCmd = Get-Command psql -ErrorAction SilentlyContinue
if ($null -ne $psqlCmd) {
    $psqlPath = $psqlCmd.Source
} else {
    $psqlCandidate = Get-ChildItem "C:\Program Files\PostgreSQL\*\bin\psql.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending |
        Select-Object -First 1
    if ($null -eq $psqlCandidate) {
        Write-Error "psql.exe was not found on PATH or under C:\Program Files\PostgreSQL."
        exit 1
    }
    $psqlPath = $psqlCandidate.FullName
}

$migrationsDir = Join-Path $PSScriptRoot "migrations"
if (-not (Test-Path -LiteralPath $migrationsDir)) {
    Write-Error "Migrations directory not found: $migrationsDir"
    exit 1
}

$migrationFiles = Get-ChildItem -LiteralPath $migrationsDir -Filter "*.sql" | Sort-Object Name
if ($migrationFiles.Count -eq 0) {
    Write-Host "No migration files found in $migrationsDir."
    exit 0
}

foreach ($file in $migrationFiles) {
    Write-Host "Applying $($file.Name)..."
    & $psqlPath $DatabaseUrl -v ON_ERROR_STOP=1 -f $file.FullName
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Migration failed on $($file.Name) with exit code $LASTEXITCODE."
        exit $LASTEXITCODE
    }
}

Write-Host "All $($migrationFiles.Count) migrations applied successfully."
