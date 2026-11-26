# KrakenSeal one-command installer for Windows PowerShell (skips fake Windows Store Python stub).
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\install.ps1            # Standalone install (safe to delete ZIP folder)
#   powershell -ExecutionPolicy Bypass -File .\install.ps1 -Editable  # Developer editable install from local git clone
param(
    [switch]$Editable
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Write-Host "==> Installing KrakenSeal on Windows..." -ForegroundColor Cyan

function Test-RealPython([string]$ExePath) {
    if (-not $ExePath) { return $false }
    if ($ExePath -match "\\Microsoft\\WindowsApps\\python") { return $false }
    try {
        $ok = & $ExePath -c "import sys; print(int(sys.version_info >= (3, 10)))" 2>$null
        return ($ok -eq "1")
    } catch {
        return $false
    }
}

$uvExe = $null
$uvCmd = Get-Command uv -ErrorAction SilentlyContinue
if ($uvCmd) {
    $uvExe = $uvCmd.Source
} elseif (Test-Path "$env:LOCALAPPDATA\hermes\bin\uv.exe") {
    $uvExe = "$env:LOCALAPPDATA\hermes\bin\uv.exe"
}

if ($uvExe) {
    $uvArgs = @("tool", "install", "--force")
    if ($Editable) {
        Write-Host "==> Found uv ($uvExe); installing editable CLI tool (developer mode)..." -ForegroundColor Green
        $uvArgs += "--editable"
    } else {
        Write-Host "==> Found uv ($uvExe); installing standalone CLI tool..." -ForegroundColor Green
    }
    $uvArgs += $ScriptDir
    & $uvExe @uvArgs
    if ($LASTEXITCODE -ne 0) {
        # On Windows, an open MCP server or Gate UI locks Scripts\python.exe during `uv tool install --force`.
        # Updating site-packages in-place via `uv pip install --python` succeeds without killing active sessions!
        $toolRoot = if ($env:UV_TOOL_DIR) { $env:UV_TOOL_DIR } else { Join-Path $env:APPDATA "uv\tools" }
        $venvPy = Join-Path $toolRoot "krakenseal\Scripts\python.exe"
        if (Test-Path $venvPy) {
            Write-Host "==> Active krakenseal process locked Scripts\; updating package in-place..." -ForegroundColor Yellow
            $pipArgs = @("pip", "install", "--python", $venvPy, "--reinstall")
            if ($Editable) { $pipArgs += "--editable" }
            $pipArgs += $ScriptDir
            & $uvExe @pipArgs
        }
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Host ""
        Write-Host "TIP: If you saw 'Access is denied' on the uv tools Scripts folder, close active AI chats / Gate UI" -ForegroundColor Yellow
        Write-Host "     using krakenseal, then re-run .\install.ps1." -ForegroundColor Yellow
        Write-Error "uv tool install failed (exit code $LASTEXITCODE)."
        exit $LASTEXITCODE
    }
} else {
    $candidates = @()
    foreach ($name in @("python", "python3", "py")) {
        $c = Get-Command $name -ErrorAction SilentlyContinue
        if ($c) { $candidates += $c.Source }
    }
    if (Test-Path "$env:USERPROFILE\.local\bin") {
        $candidates += (Get-ChildItem "$env:USERPROFILE\.local\bin\python*.exe" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName)
    }
    $realPy = $candidates | Where-Object { Test-RealPython $_ } | Select-Object -First 1
    if (-not $realPy) {
        Write-Error "Python 3.10+ (non-WindowsApps stub) or uv is required. Install uv from https://docs.astral.sh/uv/ or Python from https://python.org."
        exit 1
    }
    if ($Editable) {
        Write-Host "==> Found real Python ($realPy); installing editable package (developer mode)..." -ForegroundColor Green
        & $realPy -m pip install --user --editable $ScriptDir
    } else {
        Write-Host "==> Found real Python ($realPy); installing standalone package..." -ForegroundColor Green
        & $realPy -m pip install --user $ScriptDir
    }
    if ($LASTEXITCODE -ne 0) {
        Write-Error "pip install failed (exit code $LASTEXITCODE)."
        exit $LASTEXITCODE
    }
}

Write-Host "==> Running KrakenSeal Doctor..." -ForegroundColor Cyan
$cli = Get-Command krakenseal -ErrorAction SilentlyContinue
$uvBinCli = if ($env:UV_TOOL_BIN_DIR) { Join-Path $env:UV_TOOL_BIN_DIR "krakenseal.exe" } else { $null }
$cliExe = if ($uvBinCli -and (Test-Path $uvBinCli)) {
    $uvBinCli
} elseif ($cli) {
    $cli.Source
} elseif (Test-Path "$env:USERPROFILE\.local\bin\krakenseal.exe") {
    "$env:USERPROFILE\.local\bin\krakenseal.exe"
} else {
    $null
}
if ($cliExe) {
    & $cliExe doctor
    if ($LASTEXITCODE -ne 0) {
        Write-Error "KrakenSeal Doctor failed (exit code $LASTEXITCODE)."
        exit $LASTEXITCODE
    }
    if (-not $cli -and -not $env:UV_TOOL_BIN_DIR) {
        Write-Host "TIP: Run 'uv tool update-shell' (and restart terminal) so 'krakenseal' works from any folder." -ForegroundColor Yellow
    }
} else {
    Write-Host "NOTE: Ensure your Python/uv tools bin directory is in PATH (e.g. $env:USERPROFILE\.local\bin)." -ForegroundColor Yellow
}
Write-Host "==> Done! Inside any project folder, run: krakenseal init" -ForegroundColor Green
