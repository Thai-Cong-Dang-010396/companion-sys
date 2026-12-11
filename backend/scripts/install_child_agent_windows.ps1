#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Cài đặt OGK-Agent chạy thật dưới quyền SYSTEM trên máy của trẻ (Windows 10/11)
  và khởi chạy giao diện web http://localhost:3000 chạy ngầm để trẻ tương tác:
  - Khởi động Local HTTP API (127.0.0.1:17890) + Quét & diệt tiến trình theo tên/SHA-256
  - Khởi động Local DNS Proxy (127.0.0.1:53) + tự chuyển DNS card mạng sang 127.0.0.1
  - Tắt DNS-over-HTTPS (DoH) trên Chrome / Edge / Firefox qua Group Policy
  - Khởi chạy dịch vụ nền http://localhost:3000/?mode=agent tự cấu hình sẵn X-OGK-Local-Token
#>
param(
    [string]$ServerUrl = "https://127.0.0.1:8443",
    [string]$LocalToken = "ogk-child-local-token",
    [string]$UpstreamDns = "8.8.8.8",
    [string]$ServerCertSha256 = "",
    [string]$CaCertPath = "",
    [switch]$AllowInsecureDevSsl,
    [string]$ChildUsername = "",
    [int]$FrontendPort = 3000,
    [switch]$SkipFrontend,
    [switch]$NoOpenBrowser
)

$ErrorActionPreference = "Stop"
$BackendDir = (Resolve-Path "$PSScriptRoot\..").Path
$RepoRoot = (Resolve-Path "$BackendDir\..").Path
$DataDir = Join-Path $env:ProgramData "OGK-Agent"
$LogDir = Join-Path $DataDir "logs"

$PythonExe = Join-Path $BackendDir ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    $PythonCmd = Get-Command python -ErrorAction SilentlyContinue
    if (-not $PythonCmd) {
        throw "[OGK] Khong tim thay Python trong .venv hay PATH."
    }
    $PythonExe = $PythonCmd.Source
}
$PythonDir = Split-Path -Parent $PythonExe
$VenvRoot = Split-Path -Parent $PythonDir
$PyWin32Sys32 = Join-Path $VenvRoot "Lib\site-packages\pywin32_system32"
$BasePythonDir = ""
try {
    $BasePythonDir = (& $PythonExe -c "import sys; print(sys.base_prefix)" 2>$null | Out-String).Trim()
} catch {
    $BasePythonDir = ""
}
$script:LastAgentProbeError = "Chua kiem tra"

function Write-Utf8NoBom {
    param(
        [string]$Path,
        [string]$Content
    )
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Invoke-QuietNative {
    param([scriptblock]$Command)
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $Command 2>$null | Out-Null
    } catch {
        # Ignore benign native command stderr when cleaning up optional tasks/services
    } finally {
        $ErrorActionPreference = $prevEap
    }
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
        # Fallback for older PowerShell / missing NetTCPIP
        $lines = netstat -ano -p tcp 2>$null | Select-String -Pattern "127\.0\.0\.1:$Port\s+.*LISTENING\s+(\d+)$"
        foreach ($m in $lines) {
            $pidVal = [int]$m.Matches[0].Groups[1].Value
            if ($pidVal -gt 4) {
                Stop-Process -Id $pidVal -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

function Stop-ExistingAgentProcesses {
    try {
        $procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
            $_.ProcessId -ne $PID -and $_.CommandLine -and (
                $_.CommandLine -match "ogk_agent\.windows_service" -or
                $_.CommandLine -match "OgkAgentWindowsService" -or
                $_.CommandLine -match "serve_child_ui\.mjs"
            )
        }
        foreach ($p in $procs) {
            Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
        }
        if ($procs) {
            Start-Sleep -Milliseconds 600
        }
    } catch {
        # Fallback silently if CIM is unavailable
    }
}

function Test-AgentHealthAndAuth {
    param(
        [int]$Port,
        [string]$Token
    )
    try {
        $h = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -Method Get -TimeoutSec 2
        if ($h.status -ne "ok") {
            $script:LastAgentProbeError = "/health tra ve trang thai '$($h.status)'"
            return $false
        }
    } catch {
        $script:LastAgentProbeError = "Khong ket noi duoc http://127.0.0.1:$Port/health ($($_.Exception.Message))"
        return $false
    }
    try {
        $headers = @{ "X-OGK-Local-Token" = $Token }
        $s = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/api/v1/agent/status" -Method Get -Headers $headers -TimeoutSec 4
        if ($null -eq $s) {
            $script:LastAgentProbeError = "/api/v1/agent/status tra ve rong"
            return $false
        }
        $script:LastAgentProbeError = ""
        return $true
    } catch {
        $script:LastAgentProbeError = "/api/v1/agent/status loi ($($_.Exception.Message))"
        return $false
    }
}

function Wait-ForAgentReady {
    param(
        [int]$Port,
        [string]$Token,
        [int]$TimeoutSeconds = 25
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-AgentHealthAndAuth -Port $Port -Token $Token) {
            return $true
        }
        Start-Sleep -Milliseconds 600
    }
    return $false
}

if ($ChildUsername) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $adminMembers = net localgroup Administrators 2>$null
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($adminMembers -match "^\s*$([regex]::Escape($ChildUsername))\s*$") {
        throw "[OGK-Security] Tai khoan tre '$ChildUsername' KHONG duoc phep thuoc nhom Administrators."
    }
}

Write-Host "[OGK] Thiet lap ACL thu muc du lieu chi SYSTEM & Administrators duoc ghi..." -ForegroundColor Cyan
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
Invoke-QuietNative { & icacls $DataDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" }

$ResolvedCaPath = ""
$DataCaPath = Join-Path $DataDir "server-ca.pem"
if ($CaCertPath -and (Test-Path $CaCertPath)) {
    Copy-Item -Path (Resolve-Path $CaCertPath).Path -Destination $DataCaPath -Force
    $ResolvedCaPath = $DataCaPath
} elseif (Test-Path $DataCaPath) {
    $ResolvedCaPath = $DataCaPath
}

$VerifySslStr = if ($AllowInsecureDevSsl) { "false" } else { "true" }

Write-Host "[OGK] Cau hinh bien moi truong chay that cho may tre..." -ForegroundColor Cyan
$envContent = @"
OGK_AGENT_HOST=127.0.0.1
OGK_AGENT_PORT=17890
OGK_LOCAL_TOKEN=$LocalToken
OGK_AGENT_SERVER_URL=$ServerUrl
OGK_SERVER_CERT_SHA256=$ServerCertSha256
OGK_CA_CERT_PATH=$ResolvedCaPath
OGK_VERIFY_SSL=$VerifySslStr
OGK_REQUIRE_VISIBLE_INDICATOR=true
OGK_RETENTION_DAYS=90
OGK_ENFORCE_PROCESS_KILL=true
OGK_NATIVE_BLOCK_POPUP=true
OGK_SYSTEM_DNS_ENFORCE=true
OGK_BLOCK_DOH_ENDPOINTS=true
OGK_DNS_ENABLED=true
OGK_DNS_HOST=127.0.0.1
OGK_DNS_PORT=53
OGK_UPSTREAM_DNS=$UpstreamDns
OGK_UPSTREAM_DNS_PORT=53
OGK_DNS_BLOCK_MODE=nxdomain
"@

$BackendEnvPath = Join-Path $BackendDir ".env"
$DataEnvPath = Join-Path $DataDir ".env"
Write-Utf8NoBom -Path $BackendEnvPath -Content $envContent
Write-Utf8NoBom -Path $DataEnvPath -Content $envContent
Invoke-QuietNative { & icacls $BackendEnvPath /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" "Users:R" }
Invoke-QuietNative { & icacls $DataEnvPath /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" "Users:R" }

Write-Host "[OGK] Dung phien ban cu (neu co) de tranh xung dot cong 17890 / 3000..." -ForegroundColor Cyan
foreach ($taskName in @("OGKAgentServiceTask", "OGKChildUI")) {
    try {
        $existingTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        if ($existingTask) {
            Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
        }
    } catch {
        Invoke-QuietNative { & schtasks.exe /End /TN $taskName }
        Invoke-QuietNative { & schtasks.exe /Delete /TN $taskName /F }
    }
}
$existingSvc = Get-Service -Name "OGKAgentService" -ErrorAction SilentlyContinue
if ($existingSvc) {
    if ($existingSvc.Status -ne "Stopped") {
        Stop-Service -Name "OGKAgentService" -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }
    Invoke-QuietNative { & sc.exe delete OGKAgentService }
    Start-Sleep -Milliseconds 800
}
Stop-ProcessOnTcpPort -Port 17890
if (-not $SkipFrontend) {
    Stop-ProcessOnTcpPort -Port $FrontendPort
}
Stop-ExistingAgentProcesses

Write-Host "[OGK] Cai dat va khoi dong OGKAgentService (quyen SYSTEM)..." -ForegroundColor Cyan
$ServiceInstalled = $false
Push-Location $BackendDir
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    & $PythonExe -m ogk_agent.windows_service --startup auto install 2>&1 | Out-Host
    if ($LASTEXITCODE -eq 0) {
        $ServiceInstalled = $true
    }
} catch {
    Write-Warning "[OGK] Khong cai dat duoc Windows Service (pywin32): $($_.Exception.Message)"
} finally {
    $ErrorActionPreference = $prevEap
    Pop-Location
}

$ServiceRegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\OGKAgentService"
if ($ServiceInstalled -and (Test-Path $ServiceRegPath)) {
    $pathParts = @($PythonDir)
    if ($BasePythonDir -and ($BasePythonDir -ne $PythonDir)) {
        $pathParts += $BasePythonDir
    }
    if (Test-Path $PyWin32Sys32) {
        $pathParts += $PyWin32Sys32
    }
    $pathParts += "$env:SystemRoot\system32"
    $pathParts += "$env:SystemRoot"
    $pathParts += "$env:SystemRoot\System32\Wbem"
    $pathParts += "$env:SystemRoot\System32\WindowsPowerShell\v1.0"
    $svcEnv = @(
        "PYTHONPATH=$BackendDir",
        "OGK_ENV_FILE=$DataEnvPath",
        "PYTHONUNBUFFERED=1",
        "OGK_LOCAL_TOKEN=$LocalToken",
        "OGK_AGENT_SERVER_URL=$ServerUrl",
        "PATH=$($pathParts -join ';')"
    )
    New-ItemProperty -Path $ServiceRegPath -Name "Environment" -PropertyType MultiString -Value $svcEnv -Force | Out-Null
    $ParamsPath = Join-Path $ServiceRegPath "Parameters"
    if (Test-Path $ParamsPath) {
        New-ItemProperty -Path $ParamsPath -Name "PythonPath" -PropertyType String -Value $BackendDir -Force | Out-Null
    }
    Invoke-QuietNative { & sc.exe failure OGKAgentService reset= 60 actions= restart/5000/restart/10000/restart/30000 }

    Push-Location $BackendDir
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $PythonExe -m ogk_agent.windows_service start 2>&1 | Out-Host
    } catch {
        Write-Warning "[OGK] Windows SCM bao loi khi Start OGKAgentService: $($_.Exception.Message)"
    } finally {
        $ErrorActionPreference = $prevEap
        Pop-Location
    }

    $AgentReady = Wait-ForAgentReady -Port 17890 -Token $LocalToken -TimeoutSeconds 20
} else {
    $AgentReady = $false
}

if (-not $AgentReady) {
    Write-Warning "[OGK] OGKAgentService khong phan hoi qua pythonservice.exe ($($script:LastAgentProbeError)); chuyen sang Task Scheduler SYSTEM (run-local)..."
    Stop-Service -Name "OGKAgentService" -Force -ErrorAction SilentlyContinue
    Invoke-QuietNative { & sc.exe delete OGKAgentService }
    Stop-ProcessOnTcpPort -Port 17890
    Stop-ExistingAgentProcesses

    $AgentLauncherCmd = Join-Path $DataDir "run_agent_service.cmd"
    $LauncherBody = @"
@echo off
set "PYTHONPATH=$BackendDir"
set "OGK_ENV_FILE=$DataEnvPath"
set "OGK_LOCAL_TOKEN=$LocalToken"
set "OGK_AGENT_SERVER_URL=$ServerUrl"
set "PYTHONUNBUFFERED=1"
cd /d "$BackendDir"
"$PythonExe" -m ogk_agent.windows_service run-local
"@
    Write-Utf8NoBom -Path $AgentLauncherCmd -Content $LauncherBody

    $AgentAction = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c `"$AgentLauncherCmd`"" -WorkingDirectory $BackendDir
    $AgentTrigger = New-ScheduledTaskTrigger -AtStartup
    $AgentPrincipal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $AgentSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName "OGKAgentServiceTask" -Action $AgentAction -Trigger $AgentTrigger -Principal $AgentPrincipal -Settings $AgentSettings -Force | Out-Null
    Start-ScheduledTask -TaskName "OGKAgentServiceTask"

    $AgentReady = Wait-ForAgentReady -Port 17890 -Token $LocalToken -TimeoutSeconds 25
}

if (-not $AgentReady) {
    Write-Host "[OGK] Chi tiet kiem tra cuoi: $($script:LastAgentProbeError)" -ForegroundColor Yellow
    $AgentLogPath = Join-Path $LogDir "agent_service.log"
    if (Test-Path $AgentLogPath) {
        Write-Host "--- Log gan nhat ($AgentLogPath) ---" -ForegroundColor Yellow
        Get-Content -Path $AgentLogPath -Tail 30 | Out-Host
    }
    throw "[OGK] Agent khong ket noi duoc tai http://127.0.0.1:17890. Kiem tra log tai $LogDir\agent_service.log."
}

Write-Host "[OGK] Da xac nhan Agent hoat dong on dinh tai http://127.0.0.1:17890 (Token hop le)." -ForegroundColor Green

if (-not $SkipFrontend) {
    $NodeCmd = Get-Command node -ErrorAction SilentlyContinue
    if (-not $NodeCmd) {
        throw "[OGK] Khong tim thay Node.js de chay giao dien http://localhost:$FrontendPort."
    }
    $NodeExe = $NodeCmd.Source
    $NpmCmd = Get-Command npm.cmd -ErrorAction SilentlyContinue
    if (-not $NpmCmd) {
        $NpmCmd = Get-Command npm -ErrorAction SilentlyContinue
    }
    if (-not $NpmCmd) {
        throw "[OGK] Khong tim thay npm de build giao dien."
    }

    $FrontendEnvPath = Join-Path $RepoRoot ".env.local"
    $FrontendEnvContent = @"
VITE_OGK_AGENT_PORT=17890
VITE_OGK_LOCAL_TOKEN=$LocalToken
VITE_OGK_SERVER_URL=$ServerUrl
VITE_USE_MOCK=false
VITE_OGK_DEFAULT_MODE=child
"@
    Write-Utf8NoBom -Path $FrontendEnvPath -Content $FrontendEnvContent

    Push-Location $RepoRoot
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        if (-not (Test-Path (Join-Path $RepoRoot "node_modules"))) {
            Write-Host "[OGK] Dang cai dat node_modules cho giao dien..." -ForegroundColor Cyan
            & $NpmCmd.Source install
            if ($LASTEXITCODE -ne 0) {
                throw "[OGK] npm install that bai (ma loi $LASTEXITCODE)."
            }
        }
        Write-Host "[OGK] Dang build giao dien Tre (dist/)..." -ForegroundColor Cyan
        & $NpmCmd.Source run build
        if ($LASTEXITCODE -ne 0) {
            throw "[OGK] npm run build that bai (ma loi $LASTEXITCODE)."
        }
    } finally {
        $ErrorActionPreference = $prevEap
        Pop-Location
    }

    $ChildUiConfigPath = Join-Path $DataDir "child_ui_config.json"
    $ChildUiConfigJson = @{
        agentPort = 17890
        localToken = $LocalToken
        serverUrl = $ServerUrl
        useMock = $false
        defaultMode = "child"
    } | ConvertTo-Json -Depth 3
    Write-Utf8NoBom -Path $ChildUiConfigPath -Content $ChildUiConfigJson

    $ServeScript = Join-Path $BackendDir "scripts\serve_child_ui.mjs"
    $VbsLauncher = Join-Path $DataDir "start_child_ui.vbs"
    $VbsContent = @"
Set shell = CreateObject("WScript.Shell")
cmd = """$NodeExe"" ""$ServeScript"" --port $FrontendPort --dist ""$RepoRoot\dist"" --config ""$ChildUiConfigPath"""
shell.Run cmd, 0, False
"@
    Write-Utf8NoBom -Path $VbsLauncher -Content $VbsContent

    # Đăng ký tác vụ nền tự khởi chạy giao diện localhost:3000 khi đăng nhập Windows
    $UiAction = New-ScheduledTaskAction -Execute "wscript.exe" -Argument "`"$VbsLauncher`"" -WorkingDirectory $RepoRoot
    $UiTrigger = New-ScheduledTaskTrigger -AtLogOn
    $UiPrincipal = New-ScheduledTaskPrincipal -GroupId "BUILTIN\Users" -RunLevel Limited
    $UiSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName "OGKChildUI" -Action $UiAction -Trigger $UiTrigger -Principal $UiPrincipal -Settings $UiSettings -Force | Out-Null

    Write-Host "[OGK] Dang khoi chay ngam giao dien Tre tai http://localhost:$FrontendPort/?mode=agent..." -ForegroundColor Cyan
    Start-Process -FilePath "wscript.exe" -ArgumentList "`"$VbsLauncher`"" -WindowStyle Hidden

    $UiReady = $false
    $uiDeadline = (Get-Date).AddSeconds(12)
    while ((Get-Date) -lt $uiDeadline) {
        try {
            $resp = Invoke-RestMethod -Uri "http://127.0.0.1:$FrontendPort/healthz" -Method Get -TimeoutSec 2
            if ($resp.ok) {
                $UiReady = $true
                break
            }
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }

    if (-not $UiReady) {
        throw "[OGK] Khong the khoi chay giao dien web tai http://localhost:$FrontendPort."
    }

    Write-Host "[OGK] Giao dien Tre da san sang chay ngam tai: http://localhost:$FrontendPort/?mode=agent" -ForegroundColor Green
    if (-not $NoOpenBrowser) {
        Start-Process "http://localhost:$FrontendPort/?mode=agent"
    }
}

Invoke-QuietNative { & ipconfig /flushdns }
Write-Host "[OGK] Hoan tat kich hoat Agent + giao dien localhost:$FrontendPort." -ForegroundColor Green
Write-Host "  Luu y: Neu Edge/Chrome dang mo san truoc khi cai dat, hay dong va mo lai trinh duyet 1 lan de ap dung ngay tat DoH/QUIC." -ForegroundColor Yellow
Write-Host "  Kiem tra DNS: nslookup www.google.com 127.0.0.1"
Write-Host "  Kiem tra DoH: nslookup cloudflare-dns.com 127.0.0.1"
