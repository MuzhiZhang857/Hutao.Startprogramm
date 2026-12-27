<#
.SYNOPSIS
模块化 Mono.Cecil 补丁引擎入口。支持 StopLoss / Full / Mvp 三个阶段，强制纯 IL 写出（剥离 ReadyToRun）。
#>
[CmdletBinding()]
param(
  [ValidateSet('StopLoss','Full','Mvp')][string]$Stage = 'Mvp',
  [string]$SourceDll = '',
  [string]$AppDir = '',
  [string]$HelperDll = '',
  [string]$OutDir = '',
  [switch]$SkipV11Fixes
)
$ErrorActionPreference = 'Stop'
$patcherDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent (Split-Path -Parent $patcherDir)

if ([string]::IsNullOrWhiteSpace($SourceDll)) {
  $SourceDll = Join-Path $repoRoot 'local-only\baseline\Snap.Hutao.Remastered.dll'
}
if ([string]::IsNullOrWhiteSpace($HelperDll)) {
  $HelperDll = Join-Path $repoRoot 'dist\hardening\Snap.Hutao.Remastered.Hardening.dll'
}
if ([string]::IsNullOrWhiteSpace($OutDir)) {
  $OutDir = Join-Path $repoRoot ("dist\" + $Stage.ToLowerInvariant())
}
New-Item -ItemType Directory -Force $OutDir | Out-Null

$origSha = 'b1d59149f4135a672ae2ec55e1195c673123163a839c902d24147452eccb504f'
if (-not (Test-Path -LiteralPath $SourceDll)) { throw "Source DLL not found: $SourceDll" }
$srcHash = (Get-FileHash -LiteralPath $SourceDll -Algorithm SHA256).Hash.ToLowerInvariant()
if ($srcHash -ne $origSha) {
  Write-Warning "Source DLL hash ($srcHash) differs from official 2.0.2.0 baseline ($origSha)."
}

Add-Type -Path (Join-Path $repoRoot 'tools\cecil\lib\netstandard2.0\Mono.Cecil.dll')
. (Join-Path $patcherDir 'PatcherCommon.ps1')
. (Join-Path $patcherDir 'Modules\01-stoploss.ps1')
. (Join-Path $patcherDir 'Modules\02-security.ps1')
. (Join-Path $patcherDir 'Modules\03-debloat-mvp.ps1')
. (Join-Path $patcherDir 'Modules\04-fixes-v11.ps1')

if ([string]::IsNullOrWhiteSpace($AppDir) -or -not (Test-Path -LiteralPath $AppDir)) {
  throw "请通过 -AppDir 指定 Snap.Hutao.Remastered 2.0.2.0 安装目录"
}
$resolver = New-Object Mono.Cecil.DefaultAssemblyResolver
$resolver.AddSearchDirectory($AppDir)
Get-ChildItem $AppDir -Directory | ForEach-Object { $resolver.AddSearchDirectory($_.FullName) }
$rp = New-Object Mono.Cecil.ReaderParameters
$rp.AssemblyResolver = $resolver
$rp.InMemory = $true

$asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($SourceDll, $rp)
$module = $asm.MainModule

$helperAsm = $null
if ($Stage -in @('Full', 'Mvp')) {
  if (-not (Test-Path -LiteralPath $HelperDll)) { throw "Helper DLL not found: $HelperDll (run scripts\Build-Hardening.ps1 first)" }
  $helperAsm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($HelperDll)
  $oldOutHelper = Join-Path $OutDir 'Snap.Hutao.Remastered.Hardening.dll'
  if (Test-Path -LiteralPath $oldOutHelper) { Remove-Item -LiteralPath $oldOutHelper -Force }
}

Write-Host "=== Patching Stage: $Stage ==="
Invoke-PatchStopLoss -Module $module
if ($Stage -in @('Full', 'Mvp')) {
  Invoke-PatchSecurity -Module $module -HelperAsm $helperAsm -StripAddSentryTelemetry:($Stage -eq 'Mvp')
}
if ($Stage -eq 'Mvp') {
  Invoke-PatchDebloatMvp -Module $module -HelperAsm $helperAsm
  if (-not $SkipV11Fixes) {
    $bridge = Get-OrCreateCookieConvertBridge -Module $module -HelperAsm $helperAsm
    Invoke-PatchV11Fixes -Module $module -BridgeType $bridge.Type
  }
}

# Ensure no System.* TypeRef or MemberRef points to System.Private.CoreLib or the main module itself
$refRuntime = $module.AssemblyReferences | Where-Object { $_.Name -eq 'System.Runtime' } | Select-Object -First 1
if ($null -ne $refRuntime) {
  function Repair-TypeRefScope([Mono.Cecil.TypeReference]$tr) {
    if ($null -eq $tr) { return }
    if ($tr -is [Mono.Cecil.GenericInstanceType]) {
      Repair-TypeRefScope $tr.ElementType
      foreach ($ga in $tr.GenericArguments) { Repair-TypeRefScope $ga }
      return
    }
    if ($tr -is [Mono.Cecil.TypeSpecification]) {
      Repair-TypeRefScope $tr.ElementType
      return
    }
    if ($tr -is [Mono.Cecil.GenericParameter]) { return }
    if ($tr.Scope -and $tr.Scope.Name -eq 'System.Private.CoreLib') {
      $tr.Scope = $refRuntime
    } elseif ($tr.Scope -and $tr.Scope.Name -eq $module.Name -and $tr.Namespace -like 'System*') {
      if ($null -eq $module.GetType($tr.FullName)) { $tr.Scope = $refRuntime }
    }
  }
  foreach ($tr in $module.GetTypeReferences()) { Repair-TypeRefScope $tr }
  foreach ($ar in @($module.AssemblyReferences | Where-Object { $_.Name -eq 'System.Private.CoreLib' })) {
    $null = $module.AssemblyReferences.Remove($ar)
  }
}

# Strip ReadyToRun native header flag (write pure IL)
$module.Attributes = [Mono.Cecil.ModuleAttributes]([int]$module.Attributes -bor [int][Mono.Cecil.ModuleAttributes]::ILOnly)
$outDll = Join-Path $OutDir 'Snap.Hutao.Remastered.dll'
if (Test-Path -LiteralPath $outDll) { Remove-Item -LiteralPath $outDll -Force }
$asm.Write($outDll)
if ($null -ne $helperAsm) { $helperAsm.Dispose() }
$asm.Dispose()

# Generate SHA256SUMS.txt
$sumLines = @()
foreach ($f in (Get-ChildItem -LiteralPath $OutDir -Filter '*.dll' | Sort-Object Name)) {
  $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
  $sumLines += "$h  $($f.Name)"
  Write-Host "[Out] $($f.Name) ($($f.Length) bytes) SHA-256: $h"
}
[System.IO.File]::WriteAllLines((Join-Path $OutDir 'SHA256SUMS.txt'), $sumLines, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "=== Stage $Stage completed: $OutDir ===" -ForegroundColor Green
