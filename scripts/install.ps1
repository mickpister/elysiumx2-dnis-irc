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
  $tombJs = @'
import fs from "node:fs"; import crypto from "node:crypto";
    const dataDir = process.argv[1];
    const t = JSON.parse(fs.readFileSync(dataDir + "/container-tombstone.json", "utf8"));
    if (!t || t.schema !== "elysiumx2-dnis-container-tombstone/1" || !t.signature || !t.issuerClassicalPublicKeyPem || !t.issuerPqcPublicKeyHex) process.exit(1);
    const lp16 = (x) => { const b = typeof x === "string" ? Buffer.from(x, "utf8") : Buffer.from(x); const l = Buffer.alloc(2); l.writeUInt16BE(b.length, 0); return Buffer.concat([l, b]); };
    const dh = (tag, ...parts) => crypto.createHash("sha3-256").update(Buffer.concat([lp16(tag), ...parts.map(lp16)])).digest();
    const pem = String(t.issuerClassicalPublicKeyPem).replace(/\r\n/g, "\n");
    const pqc = String(t.issuerPqcPublicKeyHex).toLowerCase();
    // Pin against container-role.json if present (prevents attacker-signed forged tombstone)
    if (fs.existsSync(dataDir + "/container-role.json")) {
      const r = JSON.parse(fs.readFileSync(dataDir + "/container-role.json", "utf8"));
      if (!r || !r.issuerClassicalPublicKeyPem || !r.issuerPqcPublicKeyHex) process.exit(1);
      const rPem = String(r.issuerClassicalPublicKeyPem).replace(/\r\n/g, "\n");
      const rPqc = String(r.issuerPqcPublicKeyHex).toLowerCase();
      if (rPem !== pem || rPqc !== pqc) process.exit(1);
      if (r.nodeAddress !== t.nodeAddress || r.recordDigestHex !== t.deletedRoleDigestHex || r.sequence !== t.deletedSequence) process.exit(1);
      if (String(r.genesisAnchor || "").toLowerCase() !== String(t.genesisAnchor || "").toLowerCase()) process.exit(1);
    }
    // Also pin against site-identity.json if present
    for (const idFile of [dataDir + "/site-identity.json", dataDir + "/keys/site-identity.json"]) {
      if (fs.existsSync(idFile)) {
        const id = JSON.parse(fs.readFileSync(idFile, "utf8"));
        const idPem = id?.signingKeys?.classicalPublicKeyPem ? String(id.signingKeys.classicalPublicKeyPem).replace(/\r\n/g, "\n") : null;
        const idPqc = id?.signingKeys?.pqcPublicKeyHex ? String(id.signingKeys.pqcPublicKeyHex).toLowerCase() : null;
        if (idPem && idPem !== pem) process.exit(1);
        if (idPqc && idPqc !== pqc) process.exit(1);
      }
    }
    const msg = dh("ElysiumX2/DNIS/ContainerTombstone/v1", t.schema, t.nodeAddress, t.role, t.mode, t.visibility, t.deletedRoleDigestHex, String(t.deletedSequence), t.genesisAnchor, String(t.deletedAt), t.challengeId, t.nonceHex, pem, pqc);
    const h1 = dh("ElysiumX2/HybridSig/v1", t.signature.suiteId, pqc, msg);
    const edOk = crypto.verify(null, h1, crypto.createPublicKey(pem), Buffer.from(t.signature.classicalSigBase64, "base64"));
    const h2 = dh("ElysiumX2/HybridSig/ML-DSA-65/v2", h1, Buffer.from(t.signature.classicalSigBase64, "base64"));
    const mlOk = crypto.verify(null, h2, crypto.createPublicKey({ key: Buffer.from(pqc, "hex"), format: "der", type: "spki" }), Buffer.from(t.signature.pqcSignatureHex, "hex"));
    const expDig = dh("ElysiumX2/DNIS/ContainerTombstoneDigest/v1", msg.toString("hex"), t.signature.classicalSigBase64, t.signature.pqcSignatureHex).toString("hex");
    if (!edOk || !mlOk || expDig !== t.tombstoneDigestHex) process.exit(1);
'@
  & node --input-type=module -e $tombJs $UnifiedRoot 2>$null
  if ($LASTEXITCODE -eq 0) {
    Write-Host "[irc-install] Verified signed deletion tombstone in $UnifiedRoot; removing leftovers..."
    foreach ($it in @("busybox-root","keys","irc","container-role.json","container-role-chain.json","site-identity.json","container-tombstone.json")) { $p = Join-Path $UnifiedRoot $it; if (Test-Path $p) { Remove-Item -Recurse -Force $p } }
  } else {
    throw "[irc-install] Forged or unpinned container-tombstone.json in $UnifiedRoot — refusing to wipe container (fail-closed for this container only)."
  }
}
$RoleFile = Join-Path $UnifiedRoot "container-role.json"
if ((Test-Path $RoleFile) -and (-not $Reformat)) {
  $roleJs = @'
import fs from "node:fs"; import crypto from "node:crypto";
    const dataDir = process.argv[1];
    const r = JSON.parse(fs.readFileSync(dataDir + "/container-role.json", "utf8"));
    if (!r || r.schema !== "elysiumx2-dnis-container-role/1" || !r.signature || !r.issuerClassicalPublicKeyPem || !r.issuerPqcPublicKeyHex) process.exit(1);
    const lp16 = (x) => { const b = typeof x === "string" ? Buffer.from(x, "utf8") : Buffer.from(x); const l = Buffer.alloc(2); l.writeUInt16BE(b.length, 0); return Buffer.concat([l, b]); };
    const dh = (tag, ...parts) => crypto.createHash("sha3-256").update(Buffer.concat([lp16(tag), ...parts.map(lp16)])).digest();
    const pem = String(r.issuerClassicalPublicKeyPem).replace(/\r\n/g, "\n");
    const pqc = String(r.issuerPqcPublicKeyHex).toLowerCase();
    for (const idFile of [dataDir + "/site-identity.json", dataDir + "/keys/site-identity.json"]) {
      if (fs.existsSync(idFile)) {
        const id = JSON.parse(fs.readFileSync(idFile, "utf8"));
        const idPem = id?.signingKeys?.classicalPublicKeyPem ? String(id.signingKeys.classicalPublicKeyPem).replace(/\r\n/g, "\n") : null;
        const idPqc = id?.signingKeys?.pqcPublicKeyHex ? String(id.signingKeys.pqcPublicKeyHex).toLowerCase() : null;
        if (idPem && idPem !== pem) process.exit(1);
        if (idPqc && idPqc !== pqc) process.exit(1);
        if (id?.distributedId && id.distributedId !== r.nodeAddress) process.exit(1);
      }
    }
    const msg = dh("ElysiumX2/DNIS/ContainerRole/v1", r.schema, r.role, r.mode, r.visibility, String(r.sequence), r.previousDigest, r.genesisAnchor, r.nodeAddress, r.ceremonyDigest, String(r.issuedAt), pem, pqc);
    const h1 = dh("ElysiumX2/HybridSig/v1", r.signature.suiteId, pqc, msg);
    const edOk = crypto.verify(null, h1, crypto.createPublicKey(pem), Buffer.from(r.signature.classicalSigBase64, "base64"));
    const h2 = dh("ElysiumX2/HybridSig/ML-DSA-65/v2", h1, Buffer.from(r.signature.classicalSigBase64, "base64"));
    const mlOk = crypto.verify(null, h2, crypto.createPublicKey({ key: Buffer.from(pqc, "hex"), format: "der", type: "spki" }), Buffer.from(r.signature.pqcSignatureHex, "hex"));
    const expDig = dh("ElysiumX2/DNIS/ContainerRoleDigest/v1", msg.toString("hex"), r.signature.classicalSigBase64, r.signature.pqcSignatureHex, r.ircCrossSignature ? r.ircCrossSignature.ed25519SignatureBase64 : "", r.ircCrossSignature?.mlDsaSignatureHex ?? "").toString("hex");
    if (!edOk || !mlOk || expDig !== r.recordDigestHex) process.exit(1);
    console.log(r.role + "/" + r.mode + " at " + r.nodeAddress);
'@
  $assigned = & node --input-type=module -e $roleJs $UnifiedRoot 2>$null
  if ($LASTEXITCODE -eq 0 -and $assigned) {
    Write-Host "[irc-install] This container is cryptographically already assigned: $assigned"
    exit 0
  } else {
    throw "[irc-install] Existing container-role.json in $UnifiedRoot failed hybrid cryptographic verification (fail-closed for this container only)."
  }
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
