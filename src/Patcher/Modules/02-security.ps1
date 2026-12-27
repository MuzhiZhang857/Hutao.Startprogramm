# Module 02: Security Hardening (Git TLS, Cookie DPAPI, Sentry off + redundant DI cleanup)
param()

function Patch-CookieConverterMethod {
  param(
    [Parameter(Mandatory)][Mono.Cecil.MethodDefinition]$Method,
    [Parameter(Mandatory)][bool]$IsCompiledModel,
    [Parameter(Mandatory)]$Bridge
  )
  $body = $Method.Body
  $ilp = $body.GetILProcessor()
  $ins = $body.Instructions
  $toStringIdx = @()
  $parseIdx = @()
  for ($k = 0; $k -lt $ins.Count; $k++) {
    if ($ins[$k].OpCode.Name -eq 'ldtoken' -and $ins[$k].Operand -is [Mono.Cecil.MethodReference]) {
      $mr = $ins[$k].Operand
      if ($mr.Name -eq 'ToString') { $toStringIdx += $k }
      elseif ($mr.Name -eq 'Parse' -and $mr.DeclaringType.FullName -eq 'Snap.Hutao.Remastered.Web.Hoyolab.Cookie') { $parseIdx += $k }
    }
  }
  if ($toStringIdx.Count -ne 3 -or $parseIdx.Count -ne 3) {
    throw "In $($Method.DeclaringType.Name).$($Method.Name): expected 3 ToString + 3 Parse ldtokens, got $($toStringIdx.Count)/$($parseIdx.Count)"
  }
  $allIdx = @($toStringIdx + $parseIdx | Sort-Object -Descending)
  foreach ($k in $allIdx) {
    $isTo = ($k -in $toStringIdx)
    if (-not $isTo) {
      $ins[$k].Operand = $Bridge.FromProtected
      continue
    }
    $emptyOp = $ins[$k + 3]
    if ($emptyOp.OpCode.Name -ne 'call' -or $emptyOp.Operand -isnot [Mono.Cecil.GenericInstanceMethod] -or $emptyOp.Operand.Name -ne 'Empty') {
      throw "Unexpected instruction at k+3: $($emptyOp.OpCode.Name) $($emptyOp.Operand)"
    }
    [Mono.Cecil.TypeReference]$exprType = $emptyOp.Operand.GenericArguments[0]
    [Mono.Cecil.Cil.VariableDefinition]$paramVar = $null
    if (-not $IsCompiledModel) {
      $prev = $ins[$k - 1]
      if ($prev.OpCode.Name -notlike 'ldloc*') { throw "UserConfiguration expected ldloc at k-1, got $($prev.OpCode)" }
      if ($null -ne $prev.Operand) { $paramVar = [Mono.Cecil.Cil.VariableDefinition]$prev.Operand }
      elseif ($prev.OpCode.Name -eq 'ldloc.0') { $paramVar = $body.Variables[0] }
      else { throw "Unsupported ldloc macro form: $($prev.OpCode.Name)" }
      $prev.OpCode = [Mono.Cecil.Cil.OpCodes]::Ldnull
      $prev.Operand = $null
    } else {
      $pVarIns = $ins[$k - 4]
      if ($pVarIns.OpCode.Name -notlike 'ldloc*' -or $ins[$k - 3].OpCode.Name -ne 'ldtoken' -or $ins[$k - 1].Operand.Name -ne 'Convert') {
        throw "UserEntityType unexpected Convert pattern at index $k"
      }
      $paramVar = [Mono.Cecil.Cil.VariableDefinition]$pVarIns.Operand
      $pVarIns.OpCode = [Mono.Cecil.Cil.OpCodes]::Ldnull
      $pVarIns.Operand = $null
      for ($j = $k - 3; $j -le $k - 1; $j++) {
        $ins[$j].OpCode = [Mono.Cecil.Cil.OpCodes]::Nop
        $ins[$j].Operand = $null
      }
    }
    $ins[$k].Operand = $Bridge.ToProtected
    $anchor = $ins[$k + 3]
    $mkIns = {
      param($op, $opnd)
      $x = [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Nop)
      $x.OpCode = $op; $x.Operand = $opnd; return $x
    }
    $seq = @(
      (& $mkIns ([Mono.Cecil.Cil.OpCodes]::Ldc_I4_1) $null)
      (& $mkIns ([Mono.Cecil.Cil.OpCodes]::Newarr) $exprType)
      (& $mkIns ([Mono.Cecil.Cil.OpCodes]::Dup) $null)
      (& $mkIns ([Mono.Cecil.Cil.OpCodes]::Ldc_I4_0) $null)
      (& $mkIns ([Mono.Cecil.Cil.OpCodes]::Ldloc) $paramVar)
      (& $mkIns ([Mono.Cecil.Cil.OpCodes]::Stelem_Ref) $null)
    )
    for ($s = 0; $s -lt $seq.Count; $s++) {
      $ilp.InsertBefore($anchor, $seq[$s])
    }
    $ilp.Remove($anchor)
  }
  $body.MaxStackSize = [Math]::Max($body.MaxStackSize, 16)
  $body.InitLocals = $true
}

function Invoke-PatchSecurity {
  param(
    [Parameter(Mandatory)][Mono.Cecil.ModuleDefinition]$Module,
    [Parameter(Mandatory)][Mono.Cecil.AssemblyDefinition]$HelperAsm,
    [switch]$StripAddSentryTelemetry
  )
  Write-Host "[02-security] Applying security hardening patches..."

  # 1. Restore Git TLS certificate check lambda: return valid;
  $tGit = Find-TypeBySuffix -Module $Module -Suffix '.Service.Git.GitRepositoryService'
  $certLambdas = @()
  foreach ($nt in $tGit.NestedTypes) {
    foreach ($mm in $nt.Methods) {
      if ($mm.HasBody -and $mm.Parameters.Count -eq 3 -and $mm.Parameters[1].ParameterType.FullName -eq 'System.Boolean' -and $mm.ReturnType.FullName -eq 'System.Boolean' -and $mm.Name -like '<EnsureRepository>b__*') {
        $certLambdas += $mm
      }
    }
  }
  if ($certLambdas.Count -ne 1) { throw "[02-security] Cert lambda count = $($certLambdas.Count)" }
  $cm = $certLambdas[0]
  $cb = Clear-MethodBody $cm
  $cbilp = $cb.GetILProcessor()
  $cbilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg, $cm.Parameters[1]))
  $cbilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))

  # 2. InitializeSentry -> return null
  $tLog = Find-TypeBySuffix -Module $Module -Suffix 'LoggerFactoryExtension'
  $mInitSentry = Find-MethodExact -Type $tLog -Name 'InitializeSentry' -ParamCount 0
  Replace-MethodWithNull -Method $mInitSentry

  # 3. Optional (Mvp): remove redundant AddSentryTelemetry call from DependencyInjection logging lambda
  if ($StripAddSentryTelemetry) {
    $tDi = Find-TypeBySuffix -Module $Module -Suffix 'Core.DependencyInjection.DependencyInjection'
    $removed = 0
    foreach ($nt in $tDi.NestedTypes) {
      foreach ($mm in $nt.Methods) {
        if (-not $mm.HasBody) { continue }
        foreach ($ins in $mm.Body.Instructions) {
          if ($ins.OpCode.Name -eq 'call' -and $ins.Operand -is [Mono.Cecil.MethodReference] -and $ins.Operand.Name -eq 'AddSentryTelemetry') {
            # AddSentryTelemetry(ILoggingBuilder) returns the same ILoggingBuilder, so replacing call with nop preserves stack
            $ins.OpCode = [Mono.Cecil.Cil.OpCodes]::Nop
            $ins.Operand = $null
            $removed++
          }
        }
      }
    }
    # Wait: if the caller ignores return value, it's followed by pop; if it uses it, builder stays on stack!
    Write-Host "[02-security] Stripped $removed AddSentryTelemetry call(s)."
  }

  # 4. Cookie value converters (UserConfiguration + UserEntityType)
  $bridge = Get-OrCreateCookieConvertBridge -Module $Module -HelperAsm $HelperAsm
  $tUserCfg = Find-TypeBySuffix -Module $Module -Suffix 'Configuration.UserConfiguration'
  $tUserET = Find-TypeBySuffix -Module $Module -Suffix 'Compiled.UserEntityType'
  $mUCfg = Find-MethodExact -Type $tUserCfg -Name 'Configure' -ParamCount 1
  $mUCreate = Find-MethodExact -Type $tUserET -Name 'Create' -ParamCount 2
  Patch-CookieConverterMethod -Method $mUCfg -IsCompiledModel $false -Bridge $bridge
  Patch-CookieConverterMethod -Method $mUCreate -IsCompiledModel $true -Bridge $bridge
  Expand-ShortBranches -Methods @($mUCfg, $mUCreate)

  Write-Host "[02-security] Done (Git TLS, Sentry off, Cookie DPAPI 6 converters)."
}
