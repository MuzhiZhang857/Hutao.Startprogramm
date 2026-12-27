# Module 04: Track A v1.1 Bug Fixes & Hardening
# 1. AutoSignInService: skip signing in a user when RefreshCookieTokenAsync returns false
# 2. ServiceCollectionExtension: fix HutaoEndpointsForAlphaFJ keyed registration (AlphaCN -> AlphaFJ)
# 3. PluginService: validate manifest.Id against path traversal / illegal characters
# 4. ScriptingViewModel: disable AllowUnsafe in Roslyn CSharpScript execution

param()

function Add-IsInvalidPluginIdHelper {
  param(
    [Parameter(Mandatory)][Mono.Cecil.ModuleDefinition]$Module,
    [Parameter(Mandatory)][Mono.Cecil.TypeDefinition]$BridgeType
  )
  $existing = $BridgeType.Methods | Where-Object { $_.Name -eq 'IsInvalidPluginId' } | Select-Object -First 1
  if ($null -ne $existing) { return $existing }

  $refRuntime = $Module.AssemblyReferences | Where-Object { $_.Name -eq 'System.Runtime' } | Select-Object -First 1
  $mIsNullOrEmpty = New-Object Mono.Cecil.MethodReference('IsNullOrEmpty', $Module.TypeSystem.Boolean, $Module.TypeSystem.String)
  $mIsNullOrEmpty.HasThis = $false
  $mIsNullOrEmpty.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($Module.TypeSystem.String)))

  $mGetLen = New-Object Mono.Cecil.MethodReference('get_Length', $Module.TypeSystem.Int32, $Module.TypeSystem.String)
  $mGetLen.HasThis = $true

  $mGetChars = New-Object Mono.Cecil.MethodReference('get_Chars', $Module.TypeSystem.Char, $Module.TypeSystem.String)
  $mGetChars.HasThis = $true
  $mGetChars.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($Module.TypeSystem.Int32)))

  $mContains = New-Object Mono.Cecil.MethodReference('Contains', $Module.TypeSystem.Boolean, $Module.TypeSystem.String)
  $mContains.HasThis = $true
  $mContains.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($Module.TypeSystem.String)))

  # public static bool IsInvalidPluginId(string id)
  # Invalid if null/empty, contains "..", starts/ends with '.', or any char outside [A-Za-z0-9._-]
  $mAttrs = [Mono.Cecil.MethodAttributes]([int][Mono.Cecil.MethodAttributes]::Public -bor [int][Mono.Cecil.MethodAttributes]::Static -bor [int][Mono.Cecil.MethodAttributes]::HideBySig)
  $m = New-Object Mono.Cecil.MethodDefinition('IsInvalidPluginId', $mAttrs, $Module.TypeSystem.Boolean)
  $m.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition('id', [Mono.Cecil.ParameterAttributes]::None, $Module.TypeSystem.String)))
  $b = $m.Body
  $b.InitLocals = $true
  $vIdx = New-Object Mono.Cecil.Cil.VariableDefinition($Module.TypeSystem.Int32)
  $vCh  = New-Object Mono.Cecil.Cil.VariableDefinition($Module.TypeSystem.Char)
  $vLen = New-Object Mono.Cecil.Cil.VariableDefinition($Module.TypeSystem.Int32)
  $b.Variables.Add($vIdx)
  $b.Variables.Add($vCh)
  $b.Variables.Add($vLen)

  $il = $b.GetILProcessor()
  $lblInvalid = [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4_1)
  $lblValid   = [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4_0)
  $lblLoopChk = [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_0)
  $lblCharOk  = [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_0)
  $lblCheckDot = [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_1)
  $lblCheckUpper = [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_1)
  $lblCheckLower = [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_1)
  $lblLoopBody = [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_0)

  # if (string.IsNullOrEmpty(id)) return true;
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_0))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Call, $mIsNullOrEmpty))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Brtrue, $lblInvalid))

  # if (id.Contains("..")) return true;
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_0))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldstr, '..'))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Callvirt, $mContains))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Brtrue, $lblInvalid))

  # int len = id.Length;
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_0))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Callvirt, $mGetLen))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Stloc_2))

  # if (id[0] == '.' || id[len - 1] == '.') return true;
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_0))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4_0))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Callvirt, $mGetChars))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4, 46)) # '.'
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Beq, $lblInvalid))

  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_0))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_2))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4_1))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Sub))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Callvirt, $mGetChars))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4, 46)) # '.'
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Beq, $lblInvalid))

  # for (int i = 0; i < len; i++) { char c = id[i]; ... }
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4_0))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Stloc_0))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Br, $lblLoopChk))

  $il.Append($lblLoopBody)
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_0))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Callvirt, $mGetChars))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Stloc_1))

  # '0'..'9' (48..57)
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_1))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4, 48))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Blt, $lblCheckUpper))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_1))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4, 57))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ble, $lblCharOk))

  # 'A'..'Z' (65..90)
  $il.Append($lblCheckUpper)
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4, 65))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Blt, $lblCheckLower))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_1))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4, 90))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ble, $lblCharOk))

  # 'a'..'z' (97..122)
  $il.Append($lblCheckLower)
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4, 97))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Blt, $lblCheckDot))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_1))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4, 122))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ble, $lblCharOk))

  # '.', '-', '_' (46, 45, 95)
  $il.Append($lblCheckDot)
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4, 46))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Beq, $lblCharOk))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_1))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4, 45))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Beq, $lblCharOk))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_1))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4, 95))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Beq, $lblCharOk))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Br, $lblInvalid))

  # i++
  $il.Append($lblCharOk)
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4_1))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Add))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Stloc_0))

  # i < len
  $il.Append($lblLoopChk)
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_2))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Blt, $lblLoopBody))

  # return false (valid)
  $il.Append($lblValid)
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))

  # return true (invalid)
  $il.Append($lblInvalid)
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))

  $BridgeType.Methods.Add($m)
  return $m
}

function Invoke-PatchV11Fixes {
  param(
    [Parameter(Mandatory)][Mono.Cecil.ModuleDefinition]$Module,
    [Parameter(Mandatory)][Mono.Cecil.TypeDefinition]$BridgeType
  )
  Write-Host "[04-fixes-v11] Applying Track A v1.1 bug fixes & hardening..."

  # 1. AutoSignInService: abort user sign-in loop if RefreshCookieTokenAsync returns false
  $tAS = Find-TypeBySuffix -Module $Module -Suffix 'Service.SignIn.AutoSignInService'
  $ntAS = @($tAS.NestedTypes | Where-Object { $_.Name -like '*RunForAllUsersAsync*' })[0]
  $mvAS = Find-MethodExact -Type $ntAS -Name 'MoveNext' -ParamCount 0
  $insAS = $mvAS.Body.Instructions
  $patchedAS = $false
  for ($i = 0; $i -lt $insAS.Count - 2; $i++) {
    if ($insAS[$i].OpCode.Name -eq 'call' -and $insAS[$i].Operand -is [Mono.Cecil.MethodReference] -and
        $insAS[$i].Operand.Name -eq 'GetResult' -and $insAS[$i].Operand.DeclaringType.FullName -like '*ConfiguredValueTaskAwaiter*Boolean*' -and
        $insAS[$i + 1].OpCode.Name -eq 'pop') {
      # Find target outside gameRoles loop (first instruction setting <>7__wrap8 back to default after leave.s)
      $target = $null
      for ($j = $i + 2; $j -lt $insAS.Count - 1; $j++) {
        if ($insAS[$j].OpCode.Name -eq 'ldflda' -and $insAS[$j].Operand.ToString() -like '*<>7__wrap8*' -and
            $insAS[$j + 1].OpCode.Name -eq 'initobj') {
          $target = $insAS[$j - 1] # ldarg.0
          break
        }
      }
      if ($null -eq $target) { throw "[04-fixes-v11] Could not locate outer loop continuation in AutoSignInService" }
      $insAS[$i + 1].OpCode = [Mono.Cecil.Cil.OpCodes]::Brfalse
      $insAS[$i + 1].Operand = $target
      $patchedAS = $true
      break
    }
  }
  if (-not $patchedAS) { throw "[04-fixes-v11] AutoSignInService RefreshCookieTokenAsync pop not found" }
  Expand-ShortBranches -Methods @($mvAS)
  Write-Host "[04-fixes-v11] Patched AutoSignInService (skip sign-in when RefreshCookieTokenAsync fails)."

  # 2. ServiceCollectionExtension: fix AlphaFJ keyed registration (AlphaCN(0) -> AlphaFJ(1))
  $tSC = Find-TypeBySuffix -Module $Module -Suffix 'Core.DependencyInjection.ServiceCollectionExtension'
  $mAddSvc = Find-MethodExact -Type $tSC -Name 'AddServices' -ParamCount 1
  $insSC = $mAddSvc.Body.Instructions
  $patchedFJ = 0
  for ($i = 2; $i -lt $insSC.Count; $i++) {
    if ($insSC[$i].OpCode.Name -eq 'ldtoken' -and $insSC[$i].Operand -is [Mono.Cecil.TypeReference] -and
        $insSC[$i].Operand.Name -eq 'HutaoEndpointsForAlphaFJ' -and
        $insSC[$i - 2].OpCode.Name -eq 'ldc.i4.0') {
      $insSC[$i - 2].OpCode = [Mono.Cecil.Cil.OpCodes]::Ldc_I4_1
      $patchedFJ++
    }
  }
  if ($patchedFJ -ne 1) { throw "[04-fixes-v11] Expected 1 AlphaFJ key fix, got $patchedFJ" }
  Write-Host "[04-fixes-v11] Fixed ServiceCollectionExtension AlphaFJ keyed DI registration (0 -> 1)."

  # 3. PluginService: validate manifest.Id against path traversal & illegal characters
  $mIsInvalid = Add-IsInvalidPluginIdHelper -Module $Module -BridgeType $BridgeType
  $tPS = Find-TypeBySuffix -Module $Module -Suffix 'Service.Plugin.PluginService'
  $ntPS = @($tPS.NestedTypes | Where-Object { $_.Name -like '*InstallPluginAsync*' })[0]
  $mvPS = Find-MethodExact -Type $ntPS -Name 'MoveNext' -ParamCount 0
  $insPS = $mvPS.Body.Instructions
  $patchedPS = 0
  for ($i = 1; $i -lt $insPS.Count; $i++) {
    if ($insPS[$i].OpCode.Name -eq 'call' -and $insPS[$i].Operand -is [Mono.Cecil.MethodReference] -and
        $insPS[$i].Operand.Name -eq 'IsNullOrEmpty' -and
        $insPS[$i - 1].OpCode.Name -eq 'callvirt' -and $insPS[$i - 1].Operand.ToString() -like '*PluginManifest::get_Id*') {
      $insPS[$i].Operand = $mIsInvalid
      $patchedPS++
    }
  }
  if ($patchedPS -ne 1) { throw "[04-fixes-v11] Expected 1 PluginService manifest.Id validation patch, got $patchedPS" }
  Write-Host "[04-fixes-v11] Added strict manifest.Id validation in PluginService.InstallPluginAsync."

  # 4. ScriptingViewModel: WithAllowUnsafe(true -> false)
  $tSVM = Find-TypeBySuffix -Module $Module -Suffix 'ViewModel.Scripting.ScriptingViewModel'
  $ntSVM = @($tSVM.NestedTypes | Where-Object { $_.Name -like '*ExecuteScriptAsync*' })[0]
  $mvSVM = Find-MethodExact -Type $ntSVM -Name 'MoveNext' -ParamCount 0
  $insSVM = $mvSVM.Body.Instructions
  $patchedSVM = 0
  for ($i = 1; $i -lt $insSVM.Count; $i++) {
    if ($insSVM[$i].OpCode.Name -eq 'callvirt' -and $insSVM[$i].Operand -is [Mono.Cecil.MethodReference] -and
        $insSVM[$i].Operand.Name -eq 'WithAllowUnsafe' -and $insSVM[$i - 1].OpCode.Name -eq 'ldc.i4.1') {
      $insSVM[$i - 1].OpCode = [Mono.Cecil.Cil.OpCodes]::Ldc_I4_0
      $patchedSVM++
    }
  }
  if ($patchedSVM -ne 1) { throw "[04-fixes-v11] Expected 1 ScriptingViewModel WithAllowUnsafe fix, got $patchedSVM" }
  Write-Host "[04-fixes-v11] Disabled AllowUnsafe in ScriptingViewModel.ExecuteScriptAsync."

  Write-Host "[04-fixes-v11] Done (4 fixes)."
}
