#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Gỡ cài đặt OGKAgentService và khôi phục nguyên trạng DNS + chính sách DoH gốc cho Windows.
#>
$ErrorActionPreference = "Continue"
$BackendDir = (Resolve-Path "$PSScriptRoot\..").Path
$PythonExe = Join-Path $BackendDir ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    $PythonExe = (Get-Command python).Source
}

Push-Location $BackendDir
try {
    & $PythonExe -m ogk_agent.windows_service stop
    & $PythonExe -m ogk_agent.windows_service remove
    & $PythonExe -c "from pathlib import Path; import os; from ogk_agent.system_enforcer import SystemDnsAndDohEnforcer; from ogk_agent.config import get_agent_settings; SystemDnsAndDohEnforcer(get_agent_settings().resolved_db_path.parent).restore()"
} finally {
    Pop-Location
}

Write-Host "[OGK] Da dung dich vu va khoi phuc DNS he thong goc." -ForegroundColor Yellow
