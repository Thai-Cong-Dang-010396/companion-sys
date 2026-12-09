#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Gỡ cài đặt OGKAgentService và khôi phục nguyên trạng DNS (IPv4/IPv6) + chính sách DoH gốc cho Windows.
.PARAMETER RemoveData
  Tùy chọn xóa luôn thư mục dữ liệu cục bộ ProgramData\OGK-Agent và tệp .env cấu hình.
#>
param(
    [switch]$RemoveData
)

$ErrorActionPreference = "Continue"
$BackendDir = (Resolve-Path "$PSScriptRoot\..").Path
$DataDir = Join-Path $env:ProgramData "OGK-Agent"
$PythonExe = Join-Path $BackendDir ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    $PythonExe = (Get-Command python -ErrorAction SilentlyContinue).Source
}

Write-Host "[OGK] Dang dung dich vu OGKAgentService..." -ForegroundColor Cyan
if ($PythonExe) {
    Push-Location $BackendDir
    try {
        & $PythonExe -m ogk_agent.windows_service stop 2>$null
        Start-Sleep -Seconds 2
        & $PythonExe -m ogk_agent.windows_service remove 2>$null
    } finally {
        Pop-Location
    }
}

$svc = Get-Service -Name "OGKAgentService" -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne "Stopped") {
        Stop-Service -Name "OGKAgentService" -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }
    & sc.exe delete OGKAgentService | Out-Null
}

Write-Host "[OGK] Dang khoi phuc DNS card mang va go policy tat DoH trinh duyet..." -ForegroundColor Cyan
if ($PythonExe) {
    Push-Location $BackendDir
    try {
        if ($RemoveData) {
            & $PythonExe -m ogk_agent.windows_service uninstall --remove-data
        } else {
            & $PythonExe -m ogk_agent.windows_service restore-dns
        }
    } finally {
        Pop-Location
    }
} else {
    Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "Loopback|Pseudo" } | ForEach-Object {
        Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
    }
    foreach ($p in @(
        "HKLM:\SOFTWARE\Policies\Google\Chrome",
        "HKLM:\SOFTWARE\Policies\Microsoft\Edge",
        "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave-Browser",
        "HKLM:\SOFTWARE\Policies\Chromium"
    )) {
        Remove-ItemProperty -Path $p -Name "DnsOverHttpsMode" -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $p -Name "BuiltInDnsClientEnabled" -ErrorAction SilentlyContinue
    }
    Remove-Item -Path "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS" -Recurse -Force -ErrorAction SilentlyContinue
}

& ipconfig /flushdns | Out-Null

if ($RemoveData) {
    if (Test-Path $DataDir) {
        Remove-Item -Path $DataDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    $EnvPath = Join-Path $BackendDir ".env"
    if (Test-Path $EnvPath) {
        Remove-Item -Path $EnvPath -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "[OGK] Da dung, go cai dat dich vu va khoi phuc nguyen trang DNS he thong cu." -ForegroundColor Green

