<#
.SYNOPSIS
回滚胡桃重制版 2.0.2.0 至官方纯净原版（先解密 DB 中 enc1: 密文 Cookie，再还原主 DLL 并移除辅助库）。
#>
[CmdletBinding()]
param(
  [string]$AppDir = '',
  [string]$DataDir = '',
  [string]$BaselineFile = '',
  [switch]$SkipDb,
  [string]$BackupRoot = ''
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

if ([string]::IsNullOrWhiteSpace($BaselineFile)) {
  $BaselineFile = Join-Path $BackupRoot 'baseline\Snap.Hutao.Remastered.dll'
  if (-not (Test-Path -LiteralPath $BaselineFile)) {
    $BaselineFile = Join-Path $repoRoot 'local-only\baseline\Snap.Hutao.Remastered.dll'
  }
}
if (-not (Test-Path -LiteralPath $BaselineFile)) { Write-Error "未找到官方原版基线备份: $BaselineFile"; exit 4 }
$bHash = (Get-FileHash -LiteralPath $BaselineFile -Algorithm SHA256).Hash.ToLowerInvariant()
if ($bHash -ne $origSha) { Write-Error "基线备份 SHA-256 ($bHash) 与官方原版不一致，中止回滚。"; exit 4 }

if ([string]::IsNullOrWhiteSpace($DataDir)) {
  $settingsPath = Join-Path $env:LOCALAPPDATA 'SnapHutaoRemastered\settings.json'
  if (Test-Path -LiteralPath $settingsPath) {
    try { $DataDir = (Get-Content -LiteralPath $settingsPath -Raw | ConvertFrom-Json).'Snap::Hutao::Application::DataFolderPath' } catch { }
  }
  if ([string]::IsNullOrWhiteSpace($DataDir) -and -not $SkipDb) {
    Write-Error "未能从 settings.json 自动识别数据目录，为保护登录态已中止回滚。请显式传入 -DataDir `"<数据目录>`" 或 -SkipDb。"
    exit 4
  }
}
$dbPath = if ([string]::IsNullOrWhiteSpace($DataDir)) { '' } else { Join-Path $DataDir 'Userdata.db' }

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$rbDir = Join-Path $BackupRoot "rollback-$stamp"
New-Item -ItemType Directory -Force $rbDir | Out-Null
if (-not $SkipDb -and -not [string]::IsNullOrWhiteSpace($dbPath) -and (Test-Path -LiteralPath $dbPath)) {
  foreach ($suffix in @('', '-wal', '-shm')) {
    $f = "$dbPath$suffix"
    if (Test-Path -LiteralPath $f) { Copy-Item -LiteralPath $f -Destination $rbDir -Force }
  }
  try {
    . (Join-Path $scriptDir 'Db-Cookie-Tool.ps1')
    $dres = Invoke-CookieDbMigration -DbPath $dbPath -Direction Decrypt
    Write-Host "[回滚] 数据库密文 Cookie 已解密还原 ($dres)，回滚前 DB 备份至: $rbDir"
  } catch {
    Write-Error "数据库 Cookie 解密失败，为保护登录态已中止回滚（主程序未改动）：$($_.Exception.Message)"
    exit 5
  }
}

Copy-Item -LiteralPath $BaselineFile -Destination $targetDll -Force
$targetHelper = Join-Path $AppDir 'Snap.Hutao.Remastered.Hardening.dll'
if (Test-Path -LiteralPath $targetHelper) { Remove-Item -LiteralPath $targetHelper -Force }

$restoredHash = (Get-FileHash -LiteralPath $targetDll -Algorithm SHA256).Hash.ToLowerInvariant()
if ($restoredHash -ne $origSha) { Write-Error "回滚后哈希校验异常: $restoredHash"; exit 6 }

Write-Host ""
Write-Host "================ 回滚成功 ================" -ForegroundColor Green
Write-Host "已恢复官方 2.0.2.0 原版 (SHA-256: $restoredHash)，辅助库已移除。"
