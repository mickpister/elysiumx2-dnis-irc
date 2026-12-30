<#
.SYNOPSIS
  ElysiumX² DNIS IRC Container — Windows / WSL2 Installer & Auto-Start Script (install.ps1)
.DESCRIPTION
  Installs dependencies (Node.js >=24, Git, Rust/Cargo), clones or updates
  https://github.com/mickpister/elysiumx2-dnis-irc, builds rust-core, creates
  an isolated container root (~/.elysiumx2-dnis-irc-container/<label>/busybox-root),
  registers a Windows Scheduled Task for auto-start, starts the IRC daemon on
  127.0.0.1:17780, and waits for GET /health 200 OK. Idempotent.

  HOW TO RUN (Windows PowerShell):
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -Label elysium-hub

  VPN / PROXY NOTE:
    If a VPN, proxy or web forwarding is active, the daemon may not configure
    or sync with your container. Pause it, or exclude ElysiumX² from it
    (split tunneling), then press Confirm Daemon again.
#>
param(
  [string]$Label = "elysium-hub",
  [int]$Port = 17780,
  [string]$RouterUrl = "http://127.0.0.1:17777",
  [string]$KeysDir = "",
  [string]$DataDir = "",
  [ValidateSet("irc-forum", "linux-kernel")][string]$Role = "irc-forum",
  [ValidateSet("public", "private")][string]$Visibility = "public",
  [switch]$Reformat,
  [ValidateSet("unified", "legacy", "abort")][string]$MigratePrefer = "unified",
  [string]$Source = "",
  [switch]$NoAutostart,
  [switch]$UseWsl
)

$ErrorActionPreference = "Stop"
$CleanLabel = ($Label.ToLower() -replace '[^a-z0-9-]', '-').Trim('-')
if (-not $CleanLabel) { $CleanLabel = "elysium-hub" }

if ($UseWsl -and (Get-Command wsl -ErrorAction SilentlyContinue)) {
  Write-Host "[irc-install] Delegating to WSL2 sh scripts/install.sh..."
  $wslArgs = "--label $CleanLabel --port $Port --router-url $RouterUrl"
  if ($NoAutostart) { $wslArgs += " --no-autostart" }
  wsl bash -lc "curl -fsSL https://raw.githubusercontent.com/mickpister/elysiumx2-dnis-irc/main/scripts/install.sh | sh -s -- $wslArgs"
  exit $LASTEXITCODE
}

$BaseDir = Join-Path $env:USERPROFILE ".elysiumx2-dnis"
$UnifiedRoot = Join-Path $BaseDir $CleanLabel
if (-not $DataDir) { $DataDir = Join-Path $UnifiedRoot "busybox-root" }
$TombFile = Join-Path $UnifiedRoot "container-tombstone.json"
if (Test-Path $TombFile) {
  Write-Host "[irc-install] Detected deleted previous container tombstone; removing leftovers..."
  foreach ($it in @("busybox-root","keys","irc","container-role.json","container-role-chain.json","container-tombstone.json")) { $p = Join-Path $UnifiedRoot $it; if (Test-Path $p) { Remove-Item -Recurse -Force $p } }
}
$RoleFile = Join-Path $UnifiedRoot "container-role.json"
if ((Test-Path $RoleFile) -and (-not $Reformat)) {
  try { $r = Get-Content $RoleFile -Raw | ConvertFrom-Json; if ($r.role -and $r.mode -and $r.nodeAddress) { Write-Host "[irc-install] This container is cryptographically already assigned: $($r.role)/$($r.mode) at $($r.nodeAddress)"; exit 0 } } catch {}
}
$RepoDir = Join-Path $BaseDir "repo"
$LogDir  = Join-Path $DataDir "logs"
$KeyDest = Join-Path $DataDir "keys"
$StateDir = Join-Path $DataDir "data"

New-Item -ItemType Directory -Force -Path $BaseDir, $DataDir, $StateDir, $LogDir, $KeyDest | Out-Null

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  if (Get-Command winget -ErrorAction SilentlyContinue) {
    winget install --id OpenJS.NodeJS.LTS -e --accept-source-agreements --accept-package-agreements
  } else {
    throw "Node.js (>=24) is required. Install from https://nodejs.org"
  }
}
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
  if (Get-Command winget -ErrorAction SilentlyContinue) {
    winget install --id Rustlang.Rustup -e --accept-source-agreements --accept-package-agreements
  } else {
    throw "Rust/Cargo is required. Install from https://rustup.rs"
  }
}

if ($Source) {
  if (Test-Path $RepoDir) { Remove-Item -Recurse -Force $RepoDir }
  Copy-Item -Recurse -Force $Source $RepoDir
} else {
  if (Test-Path (Join-Path $RepoDir ".git")) {
    git -C $RepoDir fetch --depth 1 origin main
    git -C $RepoDir reset --hard origin/main
  } else {
    if (Test-Path $RepoDir) { Remove-Item -Recurse -Force $RepoDir }
    git clone --depth 1 https://github.com/mickpister/elysiumx2-dnis-irc.git $RepoDir
  }
}

Push-Location $RepoDir
try {
  cargo build --release --manifest-path rust-core\Cargo.toml
} finally {
  Pop-Location
}

if ($KeysDir -and (Test-Path $KeysDir)) {
  Copy-Item -Path (Join-Path $KeysDir "*") -Destination $KeyDest -Force -ErrorAction SilentlyContinue
}

$NodePath = (Get-Command node).Source
$CliJs    = Join-Path $RepoDir "web\src\cli.js"
$ArgsList = @($CliJs, "--host", "127.0.0.1", "--port", "$Port", "--label", $CleanLabel, "--data-dir", $StateDir, "--keys-dir", $KeyDest, "--router-url", $RouterUrl)

if (-not $NoAutostart) {
  try {
    $TaskName = "ElysiumX2-DNIS-IRC-$CleanLabel"
    $Action   = New-ScheduledTaskAction -Execute $NodePath -Argument ($ArgsList -join " ")
    $Trigger  = New-ScheduledTaskTrigger -AtLogOn
    Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Force | Out-Null
    Write-Host "[irc-install] Registered Windows Scheduled Task: $TaskName"
  } catch {
    Write-Warning "[irc-install] Could not register Scheduled Task (non-fatal): $_"
  }
}

$PidFile = Join-Path $DataDir "daemon.pid"
if (Test-Path $PidFile) {
  $OldPid = Get-Content $PidFile -ErrorAction SilentlyContinue
  if ($OldPid) { Stop-Process -Id ([int]$OldPid) -Force -ErrorAction SilentlyContinue }
}

$LogOut = Join-Path $LogDir "irc.log"
$LogErr = Join-Path $LogDir "irc.err.log"
$Proc = Start-Process -FilePath $NodePath -ArgumentList $ArgsList -RedirectStandardOutput $LogOut -RedirectStandardError $LogErr -WindowStyle Hidden -PassThru
Set-Content -Path $PidFile -Value $Proc.Id

$HealthUrl = "http://127.0.0.1:$Port/health"
$Ready = $false
for ($i = 0; $i -lt 30; $i++) {
  try {
    $Resp = Invoke-RestMethod -Uri $HealthUrl -TimeoutSec 2
    if ($Resp.ok -eq $true) {
      Write-Host "[irc-install] SUCCESS: DNIS IRC daemon LIVE (PID $($Proc.Id)) at $HealthUrl"
      Write-Host ($Resp | ConvertTo-Json -Compress)
      $Ready = $true
      break
    }
  } catch {}
  Start-Sleep -Seconds 1
}

if (-not $Ready) {
  Write-Error "DNIS IRC daemon did not return 200 OK on $HealthUrl within 30s. See $LogOut and $LogErr"
  exit 1
}
