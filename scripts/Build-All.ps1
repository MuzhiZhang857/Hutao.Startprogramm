<#
.SYNOPSIS
一键构建 Hardening 辅助库（Release）+ StopLoss / Full / Mvp 三个阶段，并可选执行自动化验证套件。
#>
[CmdletBinding()]
param(
  [string]$AppDir = '',
  [switch]$RunTests
)
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
if ([string]::IsNullOrWhiteSpace($AppDir) -or -not (Test-Path -LiteralPath $AppDir)) {
  throw "请通过 -AppDir 指定 Snap.Hutao.Remastered 2.0.2.0 安装目录"
}

Write-Host "=== [1/4] Building Hardening helper (Release) ==="
& (Join-Path $scriptDir 'Build-Hardening.ps1') -AppDir $AppDir

foreach ($stage in @('StopLoss', 'Full', 'Mvp')) {
  Write-Host ""
  Write-Host "=== Building Stage: $stage ==="
  & (Join-Path $repoRoot 'src\Patcher\Invoke-Patcher.ps1') -Stage $stage -AppDir $AppDir
}

if ($RunTests) {
  Write-Host ""
  Write-Host "=== Running automated verification suite ==="
  foreach ($stage in @('StopLoss', 'Full', 'Mvp')) {
    & (Join-Path $repoRoot 'tests\Verify-Patches.ps1') -Stage $stage -AppDir $AppDir
  }
}
Write-Host ""
Write-Host "=== Build-All completed ===" -ForegroundColor Green
