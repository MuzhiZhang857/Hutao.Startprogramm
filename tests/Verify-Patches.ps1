<#
.SYNOPSIS
自动化校验套件（PE 结构、Release 编译标记、IL 静态断言、隔离 ALC 反射断言、中文路径沙盒 DB 往返测试）。
绝不启动 GUI、绝不接触游戏进程、绝不打印任何 Cookie/密文明文。
#>
[CmdletBinding()]
param(
  [ValidateSet('StopLoss','Full','Mvp')][string]$Stage = 'Mvp',
  [string]$AppDir = '',
  [string]$DistDir = ''
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
if ([string]::IsNullOrWhiteSpace($DistDir)) {
  $DistDir = Join-Path $repoRoot ("dist\" + $Stage.ToLowerInvariant())
}
$dllPath = Join-Path $DistDir 'Snap.Hutao.Remastered.dll'
$hardPath = Join-Path $repoRoot 'dist\hardening\Snap.Hutao.Remastered.Hardening.dll'
$needHard = ($Stage -in @('Full','Mvp'))

$passed = 0
$failed = 0
function Assert-True {
  param([string]$Name, [bool]$Condition, [string]$Detail = '')
  if ($Condition) {
    Write-Host "  [PASS] $Name" -ForegroundColor Green
    $script:passed++
  } else {
    Write-Host "  [FAIL] $Name  $Detail" -ForegroundColor Red
    $script:failed++
  }
}

Write-Host ""
Write-Host "================ Verify Stage: $Stage ================" -ForegroundColor Cyan
Assert-True "Main DLL exists" (Test-Path -LiteralPath $dllPath) $dllPath
if ($needHard) { Assert-True "Hardening DLL exists" (Test-Path -LiteralPath $hardPath) $hardPath }

# 1. PE Header checks
$bytes = [System.IO.File]::ReadAllBytes($dllPath)
$peOff = [BitConverter]::ToInt32($bytes, 0x3C)
$optOff = $peOff + 24
$magic = [BitConverter]::ToUInt16($bytes, $optOff)
$cliDirOff = $optOff + $(if ($magic -eq 0x20B) { 224 } else { 208 })
$cliRva = [BitConverter]::ToInt32($bytes, $cliDirOff)
$secCount = [BitConverter]::ToUInt16($bytes, $peOff + 6)
$optSize = [BitConverter]::ToUInt16($bytes, $peOff + 20)
$secOff = $optOff + $optSize
$cliFileOff = 0
for ($i = 0; $i -lt $secCount; $i++) {
  $s = $secOff + $i * 40
  $va = [BitConverter]::ToUInt32($bytes, $s + 12)
  $vs = [BitConverter]::ToUInt32($bytes, $s + 8)
  $ptr = [BitConverter]::ToUInt32($bytes, $s + 20)
  $rs = [BitConverter]::ToUInt32($bytes, $s + 16)
  if ($cliRva -ge $va -and $cliRva -lt ($va + [Math]::Max($vs, $rs))) {
    $cliFileOff = $ptr + ($cliRva - $va); break
  }
}
$cliFlags = [BitConverter]::ToUInt32($bytes, $cliFileOff + 16)
$mnhRva = [BitConverter]::ToUInt32($bytes, $cliFileOff + 64)
Assert-True "PE ILOnly flag set" (($cliFlags -band 0x1) -eq 1) "CLIFlags=0x$($cliFlags.ToString('X'))"
Assert-True "PE ManagedNativeHeaderRVA == 0 (R2R stripped)" ($mnhRva -eq 0) "RVA=0x$($mnhRva.ToString('X8'))"

# 2. Cecil IL static assertions
Add-Type -Path (Join-Path $repoRoot 'tools\cecil\lib\netstandard2.0\Mono.Cecil.dll')
$asm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($dllPath)
$mod = $asm.MainModule
Assert-True "EntryPoint is Bootstrap::Main" ($asm.EntryPoint.FullName -eq 'System.Void Snap.Hutao.Remastered.Bootstrap::Main(System.String[])') "$($asm.EntryPoint.FullName)"
Assert-True "Not strong-named" (-not $asm.Name.HasPublicKey)
$hardRefs = @($mod.AssemblyReferences | Where-Object { $_.Name -like '*Hardening*' }).Count
Assert-True "No external Hardening AssemblyRef (single-DLL self-contained)" ($hardRefs -eq 0) "count=$hardRefs"
$coreLibRefs = @($mod.AssemblyReferences | Where-Object { $_.Name -eq 'System.Private.CoreLib' }).Count
Assert-True "No leaked System.Private.CoreLib AssemblyRef" ($coreLibRefs -eq 0) "count=$coreLibRefs"
$selfSysRefs = @($mod.GetMemberReferences() | Where-Object {
  $dt = $_.DeclaringType
  $dt -isnot [Mono.Cecil.GenericInstanceType] -and $dt -isnot [Mono.Cecil.TypeSpecification] -and $dt.Namespace -like 'System*' -and $dt.Scope -and $dt.Scope.Name -eq $mod.Name
})
Assert-True "No System.* MemberRef pointing to main DLL scope" ($selfSysRefs.Count -eq 0) "bad=$($selfSysRefs.Count)"

function Get-TypeS([string]$s) {
  return @($mod.Types | Where-Object { $_.FullName -eq $s -or $_.FullName.EndsWith($s) })[0]
}
function Get-MethodS($t, [string]$n, [int]$pc = -1) {
  return @($t.Methods | Where-Object { $_.Name -eq $n -and ($pc -lt 0 -or $_.Parameters.Count -eq $pc) })[0]
}

# StopLoss static assertions
$mWall = Get-MethodS (Get-TypeS 'HutaoWallpaperClient') 'GetWallpaperAsync' 2
Assert-True "IL: GetWallpaperAsync returns default" (@($mWall.Body.Instructions | Where-Object { $_.OpCode.Name -eq 'initobj' }).Count -eq 1 -and $mWall.Body.Instructions.Count -eq 4)
$mFall = Get-MethodS (Get-TypeS 'Snap.Hutao.Remastered.Web.ServerDomainService') 'TryAutoFallback' 0
Assert-True "IL: TryAutoFallback is single ret" ($mFall.Body.Instructions.Count -eq 1 -and $mFall.Body.Instructions[0].OpCode.Name -eq 'ret')
$mCs = Get-MethodS (Get-TypeS 'RepositoryCatalogService') 'get_ConnectionStatus' 0
$hasLabel = @($mCs.Body.Instructions | Where-Object { $_.OpCode.Name -eq 'ldstr' -and $_.Operand -eq '仓库目录离线 · 重连' }).Count -eq 1
Assert-True "IL: ConnectionStatus offline label clarified" $hasLabel

# Security static assertions
if ($needHard) {
  $hAsm = [Mono.Cecil.AssemblyDefinition]::ReadAssembly($hardPath)
  $dbgAttr = $hAsm.CustomAttributes | Where-Object { $_.AttributeType.FullName -eq 'System.Diagnostics.DebuggableAttribute' } | Select-Object -First 1
  $hasDisableOpt = $false
  if ($null -ne $dbgAttr -and $dbgAttr.ConstructorArguments.Count -gt 0) {
    $val = [int]$dbgAttr.ConstructorArguments[0].Value
    $hasDisableOpt = (($val -band 0x100) -ne 0)
  }
  Assert-True "Hardening DLL compiled Release (no DisableOptimizations)" (-not $hasDisableOpt) "dbgAttr=$($null -ne $dbgAttr)"
  $hAsm.Dispose()

  $tGit = Get-TypeS '.Service.Git.GitRepositoryService'
  $certM = $null
  foreach ($nt in $tGit.NestedTypes) {
    foreach ($mm in $nt.Methods) {
      if ($mm.HasBody -and $mm.Parameters.Count -eq 3 -and $mm.Parameters[1].ParameterType.FullName -eq 'System.Boolean' -and $mm.ReturnType.FullName -eq 'System.Boolean' -and $mm.Name -like '<EnsureRepository>b__*') {
        $certM = $mm
      }
    }
  }
  Assert-True "IL: Git cert lambda returns param1 (valid)" ($certM.Body.Instructions.Count -eq 2 -and $certM.Body.Instructions[0].OpCode.Name -like 'ldarg*')

  $mSentry = Get-MethodS (Get-TypeS 'LoggerFactoryExtension') 'InitializeSentry' 0
  Assert-True "IL: InitializeSentry returns null" ($mSentry.Body.Instructions.Count -eq 2 -and $mSentry.Body.Instructions[0].OpCode.Name -eq 'ldnull')

  $inlinedHC = $mod.GetType('Snap.Hutao.Remastered.Hardening.HardeningCrypto')
  Assert-True "IL: HardeningCrypto inlined inside main DLL" ($null -ne $inlinedHC -and $null -ne ($inlinedHC.Methods | Where-Object { $_.Name -eq 'ProtectString' }) -and $null -ne ($inlinedHC.Methods | Where-Object { $_.Name -eq 'UnprotectString' }))
  $hasWin32Ex = $false
  foreach ($hm in $inlinedHC.Methods) {
    if (-not $hm.HasBody) { continue }
    foreach ($hi in $hm.Body.Instructions) {
      if ($hi.Operand -is [Mono.Cecil.MemberReference] -and $hi.Operand.DeclaringType.Name -eq 'Win32Exception') { $hasWin32Ex = $true }
    }
  }
  Assert-True "IL: HardeningCrypto has NO Win32Exception ref" (-not $hasWin32Ex)
  $pinvokeBad = @()
  foreach ($hm in $inlinedHC.Methods) {
    if (-not $hm.HasPInvokeInfo) { continue }
    $pi = $hm.PInvokeInfo
    if (([int]$pi.Attributes -band [int][Mono.Cecil.PInvokeAttributes]::SupportsLastError) -ne 0) {
      $pinvokeBad += "$($hm.Name):SupportsLastError"
    }
    if ($hm.ReturnType.FullName -in @('System.Boolean','System.String','System.Char')) {
      $pinvokeBad += "$($hm.Name):Ret=$($hm.ReturnType.Name)"
    }
    foreach ($hp in $hm.Parameters) {
      if ($hp.ParameterType.FullName -notin @('System.IntPtr','System.UInt32','System.Int32')) {
        $pinvokeBad += "$($hm.Name):Param=$($hp.ParameterType.FullName)"
      }
    }
  }
  Assert-True "IL: HardeningCrypto P/Invokes are DisableRuntimeMarshalling-safe" ($pinvokeBad.Count -eq 0) ($pinvokeBad -join ', ')
  $hasCrypt32 = @($mod.ModuleReferences | Where-Object { $_.Name -eq 'crypt32.dll' }).Count -eq 1
  $hasKernel32 = @($mod.ModuleReferences | Where-Object { $_.Name -eq 'kernel32.dll' }).Count -eq 1
  Assert-True "IL: P/Invoke module refs crypt32.dll & kernel32.dll present" ($hasCrypt32 -and $hasKernel32)

  $mUCfg = Get-MethodS (Get-TypeS 'Configuration.UserConfiguration') 'Configure' 1
  $mUCreate = Get-MethodS (Get-TypeS 'Compiled.UserEntityType') 'Create' 2
  $cfgBridge = @($mUCfg.Body.Instructions | Where-Object { $_.OpCode.Name -eq 'ldtoken' -and $_.Operand -is [Mono.Cecil.MethodReference] -and $_.Operand.DeclaringType.Name -eq 'CookieConvertBridge' }).Count
  $etBridge = @($mUCreate.Body.Instructions | Where-Object { $_.OpCode.Name -eq 'ldtoken' -and $_.Operand -is [Mono.Cecil.MethodReference] -and $_.Operand.DeclaringType.Name -eq 'CookieConvertBridge' }).Count
  Assert-True "IL: UserConfiguration has 6 CookieConvertBridge refs" ($cfgBridge -eq 6) "got=$cfgBridge"
  Assert-True "IL: UserEntityType has 6 CookieConvertBridge refs" ($etBridge -eq 6) "got=$etBridge"
}

# MVP static assertions
if ($Stage -eq 'Mvp') {
  $tDi = Get-TypeS 'Core.DependencyInjection.DependencyInjection'
  $sentryCall = 0
  foreach ($nt in $tDi.NestedTypes) {
    foreach ($mm in $nt.Methods) {
      if (-not $mm.HasBody) { continue }
      $sentryCall += @($mm.Body.Instructions | Where-Object { $_.OpCode.Name -eq 'call' -and $_.Operand -is [Mono.Cecil.MethodReference] -and $_.Operand.Name -eq 'AddSentryTelemetry' }).Count
    }
  }
  Assert-True "IL: DependencyInjection no longer calls AddSentryTelemetry" ($sentryCall -eq 0) "calls=$sentryCall"

  $mHUO = Get-MethodS (Get-TypeS 'Service.Hutao.HutaoUserOptions') 'InitializeAsync' 1
  $setCalls = @($mHUO.Body.Instructions | Where-Object { $_.OpCode.Name -eq 'callvirt' -and $_.Operand.Name -eq 'Set' }).Count
  Assert-True "IL: HutaoUserOptions.InitializeAsync sets loginEvent & infoEvent" ($setCalls -eq 2) "setCalls=$setCalls"

  $mChk = Get-MethodS (Get-TypeS 'Service.Update.UpdateService') 'CheckUpdateAsync' 1
  Assert-True "IL: UpdateService.CheckUpdateAsync sets AlreadyUpdated(3)" (@($mChk.Body.Instructions | Where-Object { $_.OpCode.Name -eq 'ldc.i4.3' }).Count -eq 1 -and $mChk.Body.Instructions.Count -lt 15)

  $mTrig = Get-MethodS (Get-TypeS 'Service.Update.UpdateService') 'TriggerUpdateAsync' 3
  Assert-True "IL: UpdateService.TriggerUpdateAsync returns default" ($mTrig.Body.Instructions.Count -eq 4 -and $mTrig.Body.Instructions[1].OpCode.Name -eq 'initobj')

  $mFetch = Get-MethodS (Get-TypeS 'Service.Git.RepositoryCatalogService') 'FetchOnlineAsync' 1
  Assert-True "IL: RepositoryCatalogService.FetchOnlineAsync returns default Task" (@($mFetch.Body.Instructions | Where-Object { $_.OpCode.Name -eq 'call' -and $_.Operand.Name -eq 'FromResult' }).Count -eq 1)

  $mSetConn = Get-MethodS (Get-TypeS 'Service.Git.RepositoryCatalogService') 'SetConnectionStateAsync' 2
  Assert-True "IL: RepositoryCatalogService.SetConnectionStateAsync hides offline state" ($mSetConn.Body.Instructions.Count -eq 2 -and $mSetConn.Body.Instructions[0].Operand.Name -eq 'get_CompletedTask')

  $mEnsure = Get-MethodS (Get-TypeS '.Service.Git.GitRepositoryService') 'EnsureRepository' 5
  Assert-True "IL: GitRepositoryService protects Snap.ContentDelivery" (@($mEnsure.Body.Instructions | Where-Object { $_.OpCode.Name -eq 'ldstr' -and $_.Operand -eq 'Snap.ContentDelivery' }).Count -ge 1)

  $tHaaS = Get-TypeS 'Service.Hutao.HutaoAsAService'
  $mGetAnn = Get-MethodS $tHaaS 'GetHutaoAnnouncementCollectionAsync' 1
  Assert-True "IL: HutaoAsAService.GetHutaoAnnouncementCollectionAsync returns default" ($mGetAnn.Body.Instructions.Count -eq 4)

  $mInitHAnn = Get-MethodS (Get-TypeS 'ViewModel.Home.AnnouncementViewModel') 'InitializeHutaoAnnouncementAsync' 1
  Assert-True "IL: AnnouncementViewModel.InitializeHutaoAnnouncementAsync returns true" ($mInitHAnn.Body.Instructions.Count -eq 3 -and $mInitHAnn.Body.Instructions[0].OpCode.Name -eq 'ldc.i4.1')

  $mCloudLoad = Get-MethodS (Get-TypeS 'ViewModel.GachaLog.HutaoCloudStatisticsViewModel') 'LoadAsync' 0
  Assert-True "IL: HutaoCloudStatisticsViewModel.LoadAsync returns CompletedTask" ($mCloudLoad.Body.Instructions.Count -eq 2 -and $mCloudLoad.Body.Instructions[0].Operand.Name -eq 'get_CompletedTask')

  $mDefVal = Get-MethodS (Get-TypeS 'Web.Response.DefaultResponseValidator') 'TryValidate' 1
  $mTypVal = Get-MethodS (Get-TypeS 'Web.Response.TypedResponseValidator`1') 'TryValidate' 1
  Assert-True "IL: ResponseValidators silence offline sentinel (-1)" ((@($mDefVal.Body.Instructions | Where-Object { $_.OpCode.Name -eq 'ldstr' -and $_.Operand -eq '本地离线模式：原胡桃中心服务已停用' }).Count -eq 1) -and (@($mTypVal.Body.Instructions | Where-Object { $_.OpCode.Name -eq 'ldstr' -and $_.Operand -eq '本地离线模式：原胡桃中心服务已停用' }).Count -eq 1))

  # Confirm Mihoyo official AnnouncementService is untouched
  $tMihoyoAnn = Get-TypeS 'Service.Announcement.AnnouncementService'
  $mMiAnn = Get-MethodS $tMihoyoAnn 'PrivateGetAnnouncementWrapperAsync' 3
  Assert-True "IL: Mihoyo AnnouncementService preserved untouched" ($mMiAnn.Body.Instructions.Count -gt 10)

  # v1.1 hardening & bug fix assertions
  $ntAS = @((Get-TypeS 'Service.SignIn.AutoSignInService').NestedTypes | Where-Object { $_.Name -like '*RunForAllUsersAsync*' })[0]
  $mvAS = Get-MethodS $ntAS 'MoveNext' 0
  $asBrfalse = @($mvAS.Body.Instructions | Where-Object { $_.OpCode.Name -like 'brfalse*' -and $_.Previous -and $_.Previous.Operand -is [Mono.Cecil.MethodReference] -and $_.Previous.Operand.Name -eq 'GetResult' -and $_.Previous.Operand.DeclaringType.FullName -like '*Boolean*' }).Count
  Assert-True "IL: AutoSignInService aborts user on refresh failure" ($asBrfalse -ge 1) "hits=$asBrfalse"

  $mAddSvc = Get-MethodS (Get-TypeS 'Core.DependencyInjection.ServiceCollectionExtension') 'AddServices' 1
  $fjFixed = $false
  for ($i = 2; $i -lt $mAddSvc.Body.Instructions.Count; $i++) {
    $ins = $mAddSvc.Body.Instructions[$i]
    if ($ins.OpCode.Name -eq 'ldtoken' -and $ins.Operand -is [Mono.Cecil.TypeReference] -and $ins.Operand.Name -eq 'HutaoEndpointsForAlphaFJ' -and $mAddSvc.Body.Instructions[$i - 2].OpCode.Name -eq 'ldc.i4.1') {
      $fjFixed = $true
    }
  }
  Assert-True "IL: ServiceCollectionExtension AlphaFJ uses key 1 (AlphaFJ)" $fjFixed

  $ntPS = @((Get-TypeS 'Service.Plugin.PluginService').NestedTypes | Where-Object { $_.Name -like '*InstallPluginAsync*' })[0]
  $mvPS = Get-MethodS $ntPS 'MoveNext' 0
  $psSafe = @($mvPS.Body.Instructions | Where-Object { $_.OpCode.Name -eq 'call' -and $_.Operand -is [Mono.Cecil.MethodReference] -and $_.Operand.Name -eq 'IsInvalidPluginId' }).Count -eq 1
  Assert-True "IL: PluginService validates manifest.Id with IsInvalidPluginId" $psSafe

  $ntSVM = @((Get-TypeS 'ViewModel.Scripting.ScriptingViewModel').NestedTypes | Where-Object { $_.Name -like '*ExecuteScriptAsync*' })[0]
  $mvSVM = Get-MethodS $ntSVM 'MoveNext' 0
  $svmSafe = $false
  for ($i = 1; $i -lt $mvSVM.Body.Instructions.Count; $i++) {
    $ins = $mvSVM.Body.Instructions[$i]
    if ($ins.OpCode.Name -eq 'callvirt' -and $ins.Operand -is [Mono.Cecil.MethodReference] -and $ins.Operand.Name -eq 'WithAllowUnsafe' -and $mvSVM.Body.Instructions[$i - 1].OpCode.Name -eq 'ldc.i4.0') {
      $svmSafe = $true
    }
  }
  Assert-True "IL: ScriptingViewModel disables AllowUnsafe (false)" $svmSafe
}
$asm.Dispose()

# 3. Runtime reflection checks in isolated AssemblyLoadContext (note: .NET 11 DLL may have forwarders not loadable in .NET 10 host; run Hardening + non-GUI tests)
if ($needHard) {
  $hcCtx = [System.Runtime.Loader.AssemblyLoadContext]::new("HardeningVerify_$Stage", $true)
  try {
    $hLoad = $hcCtx.LoadFromAssemblyPath($hardPath)
    $hcType = $hLoad.GetType('Snap.Hutao.Remastered.Hardening.HardeningCrypto')
    $sample = 'dummy_cookie_token=abc123; uid=99999'
    $enc = $hcType.GetMethod('ProtectString').Invoke($null, @($sample))
    $dec = $hcType.GetMethod('UnprotectString').Invoke($null, @($enc))
    $leg = $hcType.GetMethod('UnprotectString').Invoke($null, @($sample))
    $isP = $hcType.GetMethod('IsProtected').Invoke($null, @($enc))
    $nullP = $hcType.GetMethod('ProtectString').Invoke($null, @($null))
    $nullU = $hcType.GetMethod('UnprotectString').Invoke($null, @($null))
    Assert-True "Runtime: HardeningCrypto Protect/Unprotect roundtrip" ($enc.StartsWith('enc1:') -and (-not $enc.Contains('abc123')) -and $dec -eq $sample -and $isP)
    Assert-True "Runtime: HardeningCrypto legacy plaintext & null safe" ($leg -eq $sample -and $null -eq $nullP -and $null -eq $nullU)
    $tamperOk = $false
    try { $null = $hcType.GetMethod('UnprotectString').Invoke($null, @('enc1:AAAAAAAAAAAAAAAAAAAAAA==')) } catch {
      $ex = $_.Exception
      while ($null -ne $ex -and $ex.GetType().FullName -eq 'System.Management.Automation.MethodInvocationException' -or ($null -ne $ex -and $ex.GetType().FullName -eq 'System.Reflection.TargetInvocationException')) {
        $ex = $ex.InnerException
      }
      $tamperOk = ($null -ne $ex -and $ex.GetType().FullName -eq 'System.InvalidOperationException')
    }
    Assert-True "Runtime: HardeningCrypto rejects tampered ciphertext" $tamperOk
  } finally {
    $hcCtx.Unload()
  }
}

# 4. Sandbox DB roundtrip test (including Chinese/non-ASCII path!) for Mvp
if ($Stage -eq 'Mvp') {
  $sbDir = Join-Path ([System.IO.Path]::GetTempPath()) ("HutaoVerify_测试中文路径_" + [Guid]::NewGuid().ToString('N').Substring(0,8))
  New-Item -ItemType Directory -Force $sbDir | Out-Null
  try {
    $sbDb = Join-Path $sbDir 'Userdata.db'
    $pyInit = @'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("CREATE TABLE users (InnerId TEXT PRIMARY KEY, CookieToken TEXT, Ltoken TEXT, Stoken TEXT);")
con.execute("INSERT INTO users VALUES ('id1', 'cookie_token=testA', 'ltoken=testB', 'stoken=testC');")
con.execute("INSERT INTO users VALUES ('id2', NULL, '', 'stoken=testD');")
con.commit()
con.close()
'@
    $pyInit | python - $sbDb
    . (Join-Path $repoRoot 'scripts\Db-Cookie-Tool.ps1')
    $resEnc = Invoke-CookieDbMigration -DbPath $sbDb -Direction Encrypt
    $pyChkEnc = @'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
rows = con.execute("SELECT InnerId, CookieToken, Ltoken, Stoken FROM users ORDER BY InnerId;").fetchall()
con.close()
ok = (
    rows[0][1].startswith("enc1:") and rows[0][2].startswith("enc1:") and rows[0][3].startswith("enc1:")
    and rows[1][1] is None and rows[1][2] == "" and rows[1][3].startswith("enc1:")
)
print("OK" if ok else "FAIL")
'@
    $chkEnc = $pyChkEnc | python - $sbDb
    Assert-True "Sandbox DB (Chinese path) Encrypt: 4 cells encrypted, NULL/empty preserved" ($chkEnc -eq 'OK' -and $resEnc -eq 'EncryptedCells=4, DecryptedCells=0') "$resEnc / $chkEnc"

    $resEnc2 = Invoke-CookieDbMigration -DbPath $sbDb -Direction Encrypt
    Assert-True "Sandbox DB (Chinese path) second Encrypt skips UPDATE" ($resEnc2 -like '*Already Encrypted*') "$resEnc2"

    $resDec = Invoke-CookieDbMigration -DbPath $sbDb -Direction Decrypt
    $pyChkDec = @'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
rows = con.execute("SELECT InnerId, CookieToken, Ltoken, Stoken FROM users ORDER BY InnerId;").fetchall()
con.close()
ok = (
    rows[0] == ('id1', 'cookie_token=testA', 'ltoken=testB', 'stoken=testC')
    and rows[1] == ('id2', None, '', 'stoken=testD')
)
print("OK" if ok else "FAIL")
'@
    $chkDec = $pyChkDec | python - $sbDb
    Assert-True "Sandbox DB (Chinese path) Decrypt: exact byte roundtrip" ($chkDec -eq 'OK' -and $resDec -eq 'EncryptedCells=0, DecryptedCells=4') "$resDec / $chkDec"
  } finally {
    Remove-Item -LiteralPath $sbDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}

Write-Host "---------------- Result ($Stage): $passed passed, $failed failed ----------------" -ForegroundColor $(if ($failed -eq 0) { 'Green' } else { 'Red' })
if ($failed -gt 0) { exit 1 }
