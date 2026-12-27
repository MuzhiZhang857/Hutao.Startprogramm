<#
.SYNOPSIS
使用 PowerShell 7 内置 Roslyn 将 src\Hardening\*.cs 以 Release 优化模式编译为 Snap.Hutao.Remastered.Hardening.dll（无需安装 .NET SDK）。
#>
[CmdletBinding()]
param(
  [string]$AppDir = '',
  [string]$OutDir = '',
  [string]$RefDir = ''
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if ([string]::IsNullOrWhiteSpace($OutDir)) { $OutDir = Join-Path $repoRoot 'dist\hardening' }
if ([string]::IsNullOrWhiteSpace($RefDir)) { $RefDir = Join-Path $repoRoot 'local-only\ref11' }

New-Item -ItemType Directory -Force $OutDir, $RefDir | Out-Null
$refNames = @('System.Runtime.dll','System.Runtime.InteropServices.dll','System.Runtime.Extensions.dll','netstandard.dll','mscorlib.dll')
foreach ($n in $refNames) {
  $dst = Join-Path $RefDir $n
  if (-not (Test-Path -LiteralPath $dst)) {
    $src = ''
    if (-not [string]::IsNullOrWhiteSpace($AppDir)) { $src = Join-Path $AppDir $n }
    if ([string]::IsNullOrWhiteSpace($src) -or -not (Test-Path -LiteralPath $src)) {
      $alt = Join-Path $repoRoot "build\ref11\$n"
      if (Test-Path -LiteralPath $alt) { $src = $alt } else { throw "Reference assembly not found: $n (pass -AppDir to copy from installed Snap.Hutao.Remastered)" }
    }
    Copy-Item -LiteralPath $src -Destination $dst -Force
  }
}

$srcFiles = @(Get-ChildItem -LiteralPath (Join-Path $repoRoot 'src\Hardening') -Filter '*.cs' | Sort-Object Name)
if ($srcFiles.Count -eq 0) { throw "No C# source files found under src\Hardening" }

$outDll = Join-Path $OutDir 'Snap.Hutao.Remastered.Hardening.dll'
if (Test-Path -LiteralPath $outDll) { Remove-Item -LiteralPath $outDll -Force }

$asmInfoText = @'
using System.Reflection;
[assembly: AssemblyTitle("Snap.Hutao.Remastered.Hardening")]
[assembly: AssemblyProduct("Snap.Hutao.Remastered.Hardening")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]
'@

# Load Roslyn from PowerShell 7 installation directory (Microsoft.CodeAnalysis.CSharp.dll)
$pwshDir = [System.IO.Path]::GetDirectoryName([System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName)
$roslynCore = Join-Path $pwshDir 'Microsoft.CodeAnalysis.dll'
$roslynCs = Join-Path $pwshDir 'Microsoft.CodeAnalysis.CSharp.dll'
$usedRoslyn = $false

if ((Test-Path $roslynCore) -and (Test-Path $roslynCs)) {
  Add-Type -Path $roslynCore
  Add-Type -Path $roslynCs
  $parseOpts = [Microsoft.CodeAnalysis.CSharp.CSharpParseOptions]::Default
  $trees = [System.Collections.Generic.List[Microsoft.CodeAnalysis.SyntaxTree]]::new()
  foreach ($f in $srcFiles) {
    $code = Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8
    $trees.Add([Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree]::ParseText($code, $parseOpts, $f.FullName))
  }
  $trees.Add([Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree]::ParseText($asmInfoText, $parseOpts, 'AssemblyInfo.g.cs'))

  $refs = [System.Collections.Generic.List[Microsoft.CodeAnalysis.MetadataReference]]::new()
  foreach ($n in @('System.Private.CoreLib.dll','System.Runtime.dll','System.Runtime.InteropServices.dll','netstandard.dll','mscorlib.dll','System.ComponentModel.Primitives.dll')) {
    $dstRef = Join-Path $RefDir $n
    if (-not (Test-Path $dstRef) -and -not [string]::IsNullOrWhiteSpace($AppDir)) {
      $srcRef = Join-Path $AppDir $n
      if (Test-Path $srcRef) { Copy-Item -LiteralPath $srcRef -Destination $dstRef -Force }
    }
    if (Test-Path $dstRef) {
      $refs.Add([Microsoft.CodeAnalysis.MetadataReference]::CreateFromFile($dstRef))
    }
  }

  $compOpts = [Microsoft.CodeAnalysis.CSharp.CSharpCompilationOptions]::new(
    [Microsoft.CodeAnalysis.OutputKind]::DynamicallyLinkedLibrary
  ).WithOptimizationLevel([Microsoft.CodeAnalysis.OptimizationLevel]::Release).WithDeterministic($true).WithNullableContextOptions([Microsoft.CodeAnalysis.NullableContextOptions]::Disable)

  $comp = [Microsoft.CodeAnalysis.CSharp.CSharpCompilation]::Create(
    'Snap.Hutao.Remastered.Hardening',
    $trees,
    $refs,
    $compOpts
  )
  $fs = [System.IO.File]::Create($outDll)
  try {
    $emitRes = $comp.Emit($fs)
  } finally {
    $fs.Dispose()
  }
  if (-not $emitRes.Success) {
    $errs = ($emitRes.Diagnostics | Where-Object { $_.Severity -eq 'Error' } | ForEach-Object { $_.ToString() }) -join "`n"
    throw "Roslyn Release compile failed:`n$errs"
  }
  $usedRoslyn = $true
} else {
  Write-Warning "Roslyn DLLs not found under $pwshDir; falling back to Add-Type (may include Debuggable attribute)."
  $allCode = (($srcFiles | ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8 }) -join "`n`n") + "`n" + $asmInfoText
  $refs = @(
    "$RefDir\System.Runtime.dll",
    "$RefDir\System.Runtime.InteropServices.dll",
    "$RefDir\netstandard.dll",
    "$RefDir\mscorlib.dll"
  )
  Add-Type -TypeDefinition $allCode -ReferencedAssemblies $refs -OutputAssembly $outDll -OutputType Library -ErrorAction Stop
  # Normalize assembly name & version via Cecil
  Add-Type -Path (Join-Path $repoRoot 'tools\cecil\lib\netstandard2.0\Mono.Cecil.dll')
  $hAsm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($outDll)
  $hAsm.Name.Name = 'Snap.Hutao.Remastered.Hardening'
  $hAsm.Name.Version = [Version]'1.0.0.0'
  $tmp = "$outDll.tmp"
  $hAsm.Write($tmp)
  $hAsm.Dispose()
  Move-Item -LiteralPath $tmp -Destination $outDll -Force
}

$item = Get-Item -LiteralPath $outDll
$sha = (Get-FileHash -LiteralPath $outDll -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "[Hardening] Built ($($item.Length) bytes, RoslynRelease=$usedRoslyn): $outDll"
Write-Host "[Hardening] SHA-256: $sha"
