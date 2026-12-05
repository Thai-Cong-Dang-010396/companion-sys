param(
    [int]$ServerPort = 8443,
    [switch]$ServerOnly,
    [switch]$ForceRenewCert,
    [switch]$NewWindow,
    [string]$ExtraHosts = ""
)

$ErrorActionPreference = "Stop"

$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$BackendDir = Join-Path $RootDir "backend"
$VenvDir = Join-Path $BackendDir ".venv"
$PythonExe = Join-Path $VenvDir "Scripts\python.exe"

Write-Host "=== Khoi dong nhanh OGK-Server + App Phu huynh ===" -ForegroundColor Cyan

if (-not (Test-Path $PythonExe)) {
    Write-Host "[1/4] Tao Python virtualenv tai $VenvDir ..." -ForegroundColor Yellow
    python -m venv $VenvDir
    & $PythonExe -m pip install --upgrade pip
    & $PythonExe -m pip install -r (Join-Path $BackendDir "requirements.txt")
}

$EnvFile = Join-Path $BackendDir ".env"
if (-not (Test-Path $EnvFile)) {
    Copy-Item (Join-Path $BackendDir ".env.example") $EnvFile
    Write-Host "[2/4] Da tao file backend\.env tu .env.example" -ForegroundColor Green
}

Push-Location $BackendDir
$ServerProc = $null
try {
    Write-Host "[3/4] Kiem tra IP hien tai & cap nhat cert.pem neu IP thay doi..." -ForegroundColor Yellow
    if ($ExtraHosts -ne "") {
        $env:OGK_TLS_EXTRA_HOSTS = $ExtraHosts
    }
    $CertArgs = @("-m", "ogk_server.dev_cert")
    if ($ForceRenewCert) {
        $CertArgs += "--force"
    }
    $CertOutput = & $PythonExe @CertArgs
    Write-Host "    $CertOutput" -ForegroundColor Gray

    $CertFile = Join-Path $BackendDir "certs\cert.pem"
    $KeyFile = Join-Path $BackendDir "certs\key.pem"

    $LanIp = (& $PythonExe -c "from ogk_server.dev_cert import detect_lan_ip; print(detect_lan_ip() or '127.0.0.1')").Trim()

    Write-Host ""
    Write-Host "------------------------------------------------------------" -ForegroundColor DarkCyan
    Write-Host " OGK-Server HTTPS : https://127.0.0.1:$ServerPort" -ForegroundColor Green
    Write-Host " OGK-Server LAN   : https://${LanIp}:$ServerPort" -ForegroundColor Green
    if (-not $ServerOnly) {
        Write-Host " React Frontend   : http://localhost:3000" -ForegroundColor Green
    }
    Write-Host " Tai khoan mau    : phuhuynh@ogk.local / ogk-demo-parent-change-me" -ForegroundColor White
    Write-Host " LUU Y: Mo https://127.0.0.1:$ServerPort/health tren trinh duyet" -ForegroundColor Yellow
    Write-Host "        va bam 'Tiep tuc truy cap' lan dau de tin cay SSL local." -ForegroundColor Yellow
    Write-Host "------------------------------------------------------------" -ForegroundColor DarkCyan
    Write-Host ""

    $UvicornArgs = @(
        "-m", "uvicorn", "ogk_server.main:app",
        "--host", "0.0.0.0",
        "--port", "$ServerPort",
        "--ssl-keyfile", $KeyFile,
        "--ssl-certfile", $CertFile
    )

    if (-not $ServerOnly) {
        if (-not (Test-Path (Join-Path $RootDir "node_modules"))) {
            Write-Host "[4/4] Cai dat npm packages cho Frontend React..." -ForegroundColor Yellow
            Push-Location $RootDir
            try {
                npm install
            } finally {
                Pop-Location
            }
        }

        if ($NewWindow) {
            Write-Host "[4/4] Khoi chay OGK-Server (cua so moi) va Frontend React..." -ForegroundColor Cyan
            Start-Process powershell -ArgumentList @(
                "-NoExit",
                "-Command",
                "Set-Location '$BackendDir'; & '$PythonExe' -m uvicorn ogk_server.main:app --host 0.0.0.0 --port $ServerPort --ssl-keyfile '$KeyFile' --ssl-certfile '$CertFile'"
            )
        } else {
            Write-Host "[4/4] Dang chay OGK-Server + Frontend React trong cung terminal (Ctrl+C de dung ca 2)..." -ForegroundColor Cyan
            $ServerProc = Start-Process -FilePath $PythonExe -ArgumentList $UvicornArgs -WorkingDirectory $BackendDir -NoNewWindow -PassThru
            Start-Sleep -Milliseconds 600
            if ($ServerProc.HasExited) {
                throw "OGK-Server thoat som voi ma loi $($ServerProc.ExitCode)."
            }
        }

        Push-Location $RootDir
        try {
            npm run dev
        } finally {
            Pop-Location
        }
    } else {
        Write-Host "[4/4] Dang chay OGK-Server HTTPS tai 0.0.0.0:$ServerPort ..." -ForegroundColor Cyan
        & $PythonExe @UvicornArgs
    }
} finally {
    if ($ServerProc -and -not $ServerProc.HasExited) {
        Write-Host "`nDang dung OGK-Server (PID $($ServerProc.Id))..." -ForegroundColor Yellow
        Stop-Process -Id $ServerProc.Id -Force -ErrorAction SilentlyContinue
    }
    Pop-Location
}
