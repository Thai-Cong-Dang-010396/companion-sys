#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Gỡ cài đặt OGKAgentService / tác vụ nền OGKChildUI và khôi phục nguyên trạng DNS (IPv4/IPv6) + chính sách DoH gốc cho Windows.
.PARAMETER FrontendPort
  Cổng giao diện máy trẻ cần dừng tiến trình lắng nghe (mặc định 3000).
.PARAMETER RemoveData
  Tùy chọn xóa luôn thư mục dữ liệu cục bộ ProgramData\OGK-Agent và tệp .env cấu hình.
#>
param(
    [int]$FrontendPort = 3000,
    [switch]$RemoveData
)

$ErrorActionPreference = "Continue"
$BackendDir = (Resolve-Path "$PSScriptRoot\..").Path
$RepoRoot = (Resolve-Path "$BackendDir\..").Path
$DataDir = Join-Path $env:ProgramData "OGK-Agent"
$PythonExe = Join-Path $BackendDir ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    $PythonExe = (Get-Command python -ErrorAction SilentlyContinue).Source
}

function Stop-ProcessOnTcpPort {
    param([int]$Port)
    try {
        $conns = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
        foreach ($conn in $conns) {
            if ($conn.OwningProcess -gt 4) {
                Stop-Process -Id $conn.OwningProcess -Force -ErrorAction SilentlyContinue
            }
        }
    } catch {
        # ignore
    }
}

Write-Host "[OGK] Dang dung dich vu OGKAgentService va giao dien nen OGKChildUI..." -ForegroundColor Cyan
foreach ($taskName in @("OGKAgentServiceTask", "OGKChildUI")) {
    & schtasks.exe /End /TN $taskName 2>$null | Out-Null
    & schtasks.exe /Delete /TN $taskName /F 2>$null | Out-Null
}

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

Stop-ProcessOnTcpPort -Port 17890
Stop-ProcessOnTcpPort -Port $FrontendPort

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
        "HKLM:\SOFTWARE\Policies\Chromium",
        "HKLM:\SOFTWARE\Policies\CocCoc\Browser",
        "HKLM:\SOFTWARE\Policies\Opera Software",
        "HKLM:\SOFTWARE\Policies\Vivaldi"
    )) {
        Remove-ItemProperty -Path $p -Name "DnsOverHttpsMode" -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $p -Name "BuiltInDnsClientEnabled" -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $p -Name "QuicAllowed" -ErrorAction SilentlyContinue
    }
    Remove-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" -Name "EnableAutoDoh" -ErrorAction SilentlyContinue
    Remove-Item -Path "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS" -Recurse -Force -ErrorAction SilentlyContinue
}

& ipconfig /flushdns | Out-Null

if ($RemoveData) {
    if (Test-Path $DataDir) {
        Remove-Item -Path $DataDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    foreach ($p in @(
        (Join-Path $BackendDir ".env"),
        (Join-Path $RepoRoot ".env.local")
    )) {
        if (Test-Path $p) {
            Remove-Item -Path $p -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Host "[OGK] Da dung agent + giao dien localhost:$FrontendPort, go cai dat va khoi phuc nguyen trang DNS he thong cu." -ForegroundColor Green
