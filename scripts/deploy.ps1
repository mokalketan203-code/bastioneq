<#
.SYNOPSIS
    SecureMesh Windows/PowerShell Deployment & Health Probe Orchestrator
.DESCRIPTION
    Builds, configures, and launches the SecureMesh infrastructure using Docker Compose
    and verifies PostgreSQL and Control Plane health probe endpoints.
#>
[CmdletBinding()]
param (
    [ValidateSet("dev", "prod")]
    [string]$Mode = "dev",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$rootDir = Split-Path -Parent $scriptDir
Set-Location $rootDir

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  SecureMesh - Production Readiness & Deployment Pipeline " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Environment Verification
$envFile = Join-Path $rootDir ".env"
$exampleFile = Join-Path $rootDir ".env.example"

if (-not (Test-Path $envFile)) {
    if (Test-Path $exampleFile) {
        Write-Host "[!] .env file not found. Copying from .env.example..." -ForegroundColor Yellow
        Copy-Item $exampleFile $envFile
        Write-Host "[!] Generated default .env file. Please review your credentials." -ForegroundColor Yellow
    } else {
        Write-Error "[-] Neither .env nor .env.example found in $rootDir"
    }
}

# 2. Check for Docker Compose tool
$composeTool = $null
if (Get-Command "docker-compose" -ErrorAction SilentlyContinue) {
    $composeTool = "docker-compose"
} else {
    try {
        $testCompose = & docker compose version 2>&1
        if ($LASTEXITCODE -eq 0) {
            $composeTool = "docker compose"
        }
    } catch {
        # continue
    }
}

if (-not $composeTool) {
    Write-Error "[-] Neither 'docker-compose' nor 'docker compose' was found in PATH."
}

Write-Host "[+] Using compose command: $composeTool" -ForegroundColor Green

$composeFile = if ($Mode -eq "prod") { "docker-compose.prod.yml" } else { "docker-compose.yml" }
Write-Host "[*] Selected configuration: $composeFile (Mode: $Mode)" -ForegroundColor Cyan

# 3. Build & Run
if (-not $SkipBuild) {
    Write-Host "[*] Building container images..." -ForegroundColor Cyan
    if ($composeTool -eq "docker-compose") {
        & docker-compose -f $composeFile build
    } else {
        & docker compose -f $composeFile build
    }
}

Write-Host "[*] Starting containers in detached mode..." -ForegroundColor Cyan
if ($composeTool -eq "docker-compose") {
    & docker-compose -f $composeFile up -d
} else {
    & docker compose -f $composeFile up -d
}

# 4. Probe Orchestration Verification
Write-Host "[*] Waiting for Control Plane and PostgreSQL readiness probes..." -ForegroundColor Cyan
$maxAttempts = 30
$attempt = 0
$healthy = $false
$healthUrl = "http://localhost:8080/healthz"
$readyUrl = "http://localhost:8080/readyz"

while ($attempt -lt $maxAttempts) {
    $attempt++
    Start-Sleep -Seconds 2
    try {
        $liveness = Invoke-RestMethod -Uri $healthUrl -Method Get -TimeoutSec 2 -ErrorAction Stop
        if ($liveness.status -eq "healthy") {
            try {
                $readiness = Invoke-RestMethod -Uri $readyUrl -Method Get -TimeoutSec 2 -ErrorAction Stop
                if ($readiness.status -eq "ready") {
                    $healthy = $true
                    Write-Host "[+] Liveness and Readiness probes passed!" -ForegroundColor Green
                    Write-Host "    DB Status: $($readiness.database)" -ForegroundColor Green
                    break
                }
            } catch {
                Write-Host "    Readiness pending (DB sync/migrations in progress)... (attempt $attempt/$maxAttempts)" -ForegroundColor DarkGray
            }
        }
    } catch {
        Write-Host "    Control plane starting... (attempt $attempt/$maxAttempts)" -ForegroundColor DarkGray
    }
}

if (-not $healthy) {
    Write-Host "[-] Warning: Health probe verification timed out." -ForegroundColor Red
    Write-Host "[-] Check logs via: $composeTool -f $composeFile logs" -ForegroundColor Red
} else {
    Write-Host "==========================================================" -ForegroundColor Green
    Write-Host "  SecureMesh Deployment Complete and Operational!         " -ForegroundColor Green
    Write-Host "  Control Plane:      http://localhost:8080                " -ForegroundColor Cyan
    Write-Host "  Web Dashboard:      http://localhost:3000                " -ForegroundColor Cyan
    Write-Host "  Liveness Endpoint:  http://localhost:8080/healthz        " -ForegroundColor DarkCyan
    Write-Host "  Readiness Endpoint: http://localhost:8080/readyz         " -ForegroundColor DarkCyan
    Write-Host "==========================================================" -ForegroundColor Green
}
