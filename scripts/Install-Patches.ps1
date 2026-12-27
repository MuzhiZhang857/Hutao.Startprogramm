<#
.SYNOPSIS
部署胡桃重制版 2.0.2.0 补丁（支持 StopLoss / Full / Mvp，默认 Mvp）。
#>
[CmdletBinding()]
param(
  [string]$AppDir = '',
  [ValidateSet('StopLoss','Full','Mvp')][string]$Stage = 'Mvp',
  [string]$DataDir = '',
  [switch]$SkipDb,
  [string]$BackupRoot = '',
  [switch]$DisableNativeSentry
)
$ErrorActionPreference = 'Stop'
$origSha = 'b1d59149f4135a672ae2ec55e1195c673123163a839c902d24147452eccb504f'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
if ([string]::IsNullOrWhiteSpace($AppDir) -or -not (Test-Path -LiteralPath $AppDir)) {
  Write-Error "请通过 -AppDir 指定 Snap.Hutao.Remastered 2.0.2.0 安装目录"; exit 3
}
if ([string]::IsNullOrWhiteSpace($BackupRoot)) {
  $BackupRoot = Join-Path $repoRoot 'patch-backups'
}

$procs = Get-Process -Name 'Snap.Hutao.Remastered' -ErrorAction SilentlyContinue
if ($procs) {
  $pids = ($procs | ForEach-Object { $_.Id }) -join ', '
  Write-Host "[中止] 检测到胡桃正在运行 (PID: $pids)。请先正常关闭胡桃窗口后再运行。" -ForegroundColor Yellow
  exit 2
}

$targetDll = Join-Path $AppDir 'Snap.Hutao.Remastered.dll'
if (-not (Test-Path -LiteralPath $targetDll)) { Write-Error "未找到目标主程序集: $targetDll"; exit 3 }
try {
  $fs = [System.IO.File]::Open($targetDll, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
  $fs.Close()
} catch {
  Write-Host "[中止] 当前账户无写入权限，请使用“以管理员身份运行”的 PowerShell 再执行。" -ForegroundColor Yellow
  exit 3
}

$stageLower = $Stage.ToLowerInvariant()
$srcDir = Join-Path $repoRoot "dist\$stageLower"
$srcMain = Join-Path $srcDir 'Snap.Hutao.Remastered.dll'
$needDbEncrypt = ($Stage -in @('Full','Mvp'))
if (-not (Test-Path -LiteralPath $srcMain)) { Write-Error "未找到补丁载荷: $srcMain（请先运行 scripts\Build-All.ps1）"; exit 4 }

# Ensure baseline backup exists
$baselineDir = Join-Path $BackupRoot 'baseline'
$baselineDll = Join-Path $baselineDir 'Snap.Hutao.Remastered.dll'
New-Item -ItemType Directory -Force $baselineDir | Out-Null
$currentHash = (Get-FileHash -LiteralPath $targetDll -Algorithm SHA256).Hash.ToLowerInvariant()
if (-not (Test-Path -LiteralPath $baselineDll)) {
  if ($currentHash -eq $origSha) {
    Copy-Item -LiteralPath $targetDll -Destination $baselineDll
    Write-Host "[备份] 已保存官方原版主 DLL 到基线备份: $baselineDll"
  } elseif (Test-Path (Join-Path $repoRoot 'local-only\baseline\Snap.Hutao.Remastered.dll')) {
    Copy-Item -LiteralPath (Join-Path $repoRoot 'local-only\baseline\Snap.Hutao.Remastered.dll') -Destination $baselineDll
    Write-Host "[备份] 已从 local-only 同步官方原版基线备份: $baselineDll"
  } else {
    Write-Warning "当前主 DLL 哈希非官方原版 ($currentHash)，未写入 baseline。"
  }
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$bakDir = Join-Path $BackupRoot "backup-$stamp-$Stage"
New-Item -ItemType Directory -Force $bakDir | Out-Null
Copy-Item -LiteralPath $targetDll -Destination (Join-Path $bakDir 'Snap.Hutao.Remastered.dll') -Force
$targetHelper = Join-Path $AppDir 'Snap.Hutao.Remastered.Hardening.dll'
if (Test-Path -LiteralPath $targetHelper) { Copy-Item -LiteralPath $targetHelper -Destination $bakDir -Force }

if ([string]::IsNullOrWhiteSpace($DataDir)) {
  $settingsPath = Join-Path $env:LOCALAPPDATA 'SnapHutaoRemastered\settings.json'
  if (Test-Path -LiteralPath $settingsPath) {
    try { $DataDir = (Get-Content -LiteralPath $settingsPath -Raw | ConvertFrom-Json).'Snap::Hutao::Application::DataFolderPath' } catch { }
  }
  if ([string]::IsNullOrWhiteSpace($DataDir) -and -not $SkipDb) {
    Write-Warning "未能从 settings.json 自动识别数据目录；请显式传入 -DataDir 立即加密现有 Userdata.db，或传入 -SkipDb 跳过。"
  }
}
$dbPath = if ([string]::IsNullOrWhiteSpace($DataDir)) { '' } else { Join-Path $DataDir 'Userdata.db' }

if ($needDbEncrypt -and -not $SkipDb -and -not [string]::IsNullOrWhiteSpace($dbPath) -and (Test-Path -LiteralPath $dbPath)) {
  try {
    foreach ($suffix in @('', '-wal', '-shm')) {
      $f = "$dbPath$suffix"
      if (Test-Path -LiteralPath $f) { Copy-Item -LiteralPath $f -Destination $bakDir -Force }
    }
    . (Join-Path $scriptDir 'Db-Cookie-Tool.ps1')
    $mres = Invoke-CookieDbMigration -DbPath $dbPath -Direction Encrypt
    Write-Host "[安全加固] 数据库 Cookie 就地 DPAPI 加密完成 ($mres)，备份位于: $bakDir"
  } catch {
    Write-Warning "数据库立即加密未完成（应用内保存账号时仍会自动加密）：$($_.Exception.Message)"
  }
}

Copy-Item -LiteralPath $srcMain -Destination $targetDll -Force
# HardeningCrypto is now inlined directly inside Snap.Hutao.Remastered.dll; remove any stale external helper DLL
if (Test-Path -LiteralPath $targetHelper) {
  Remove-Item -LiteralPath $targetHelper -Force
}

$expMain = (Get-FileHash -LiteralPath $srcMain -Algorithm SHA256).Hash
$gotMain = (Get-FileHash -LiteralPath $targetDll -Algorithm SHA256).Hash
if ($expMain -ne $gotMain) { Write-Error "主 DLL 写入校验失败"; exit 5 }

# Optional: disable native Sentry flag in runtimeconfig.json (with automatic backup)
if ($DisableNativeSentry) {
  $rcPath = Join-Path $AppDir 'Snap.Hutao.Remastered.runtimeconfig.json'
  if (Test-Path -LiteralPath $rcPath) {
    Copy-Item -LiteralPath $rcPath -Destination (Join-Path $bakDir 'Snap.Hutao.Remastered.runtimeconfig.json') -Force
    $rcObj = Get-Content -LiteralPath $rcPath -Raw | ConvertFrom-Json
    if ($rcObj.runtimeOptions.configProperties.PSObject.Properties['Sentry.Native.IsEnabled']) {
      $rcObj.runtimeOptions.configProperties.'Sentry.Native.IsEnabled' = $false
      $rcObj | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $rcPath -Encoding UTF8
      Write-Host "[安全加固] 已将 runtimeconfig.json 中 Sentry.Native.IsEnabled 设为 false（已备份至 $bakDir）。"
    }
  }
}

Write-Host ""
Write-Host "================ 部署成功 ($Stage) ================" -ForegroundColor Green
Write-Host "目标目录: $AppDir"
Write-Host "主 DLL SHA-256: $gotMain"
Write-Host "备份目录: $bakDir"
Write-Host "回滚命令: .\Uninstall-Patches.ps1 -AppDir `"$AppDir`""
