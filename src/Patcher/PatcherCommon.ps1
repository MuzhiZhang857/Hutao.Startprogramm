# Shared Mono.Cecil helpers for Hutao.Startprogramm Patcher

function Find-TypeBySuffix {
  param(
    [Parameter(Mandatory)][Mono.Cecil.ModuleDefinition]$Module,
    [Parameter(Mandatory)][string]$Suffix
  )
  $found = @($Module.Types | Where-Object { $_.FullName -eq $Suffix -or $_.FullName.EndsWith($Suffix) })
  if ($found.Count -ne 1) {
    throw "Expected exactly 1 type matching '$Suffix', got $($found.Count)."
  }
  return $found[0]
}

function Find-MethodExact {
  param(
    [Parameter(Mandatory)][Mono.Cecil.TypeDefinition]$Type,
    [Parameter(Mandatory)][string]$Name,
    [int]$ParamCount = -1
  )
  $found = @($Type.Methods | Where-Object { $_.Name -eq $Name -and ($ParamCount -lt 0 -or $_.Parameters.Count -eq $ParamCount) })
  if ($found.Count -ne 1) {
    throw "Expected exactly 1 method '$($Type.FullName).$Name' (params=$ParamCount), got $($found.Count)."
  }
  return $found[0]
}

function Clear-MethodBody {
  param([Parameter(Mandatory)][Mono.Cecil.MethodDefinition]$Method)
  $body = $Method.Body
  $body.ExceptionHandlers.Clear()
  $body.Variables.Clear()
  $body.Instructions.Clear()
  $body.InitLocals = $false
  return $body
}

function Replace-MethodWithRet {
  param([Parameter(Mandatory)][Mono.Cecil.MethodDefinition]$Method)
  $body = Clear-MethodBody $Method
  $body.GetILProcessor().Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
}

function Replace-MethodWithNull {
  param([Parameter(Mandatory)][Mono.Cecil.MethodDefinition]$Method)
  $body = Clear-MethodBody $Method
  $ilp = $body.GetILProcessor()
  $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldnull))
  $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
}

function Replace-MethodWithDefault {
  param([Parameter(Mandatory)][Mono.Cecil.MethodDefinition]$Method)
  $body = Clear-MethodBody $Method
  $retType = $Method.ReturnType
  $ilp = $body.GetILProcessor()
  if ($retType.FullName -eq 'System.Void') {
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
    return
  }
  if ($retType.IsValueType -or $retType.IsGenericInstance) {
    $var = New-Object Mono.Cecil.Cil.VariableDefinition($retType)
    $body.Variables.Add($var)
    $body.InitLocals = $true
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloca_S, $var))
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Initobj, $retType))
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_S, $var))
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
  } else {
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldnull))
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
  }
}

function Replace-MethodWithValueTaskBool {
  param(
    [Parameter(Mandatory)][Mono.Cecil.ModuleDefinition]$Module,
    [Parameter(Mandatory)][Mono.Cecil.MethodDefinition]$Method,
    [Parameter(Mandatory)][bool]$Value
  )
  $rt = $Method.ReturnType
  $vtCtor = New-Object Mono.Cecil.MethodReference('.ctor', $Module.TypeSystem.Void, $rt)
  $vtCtor.HasThis = $true
  $vtCtor.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($rt.ElementType.GenericParameters[0])))
  $b = Clear-MethodBody $Method
  $il = $b.GetILProcessor()
  $op = if ($Value) { [Mono.Cecil.Cil.OpCodes]::Ldc_I4_1 } else { [Mono.Cecil.Cil.OpCodes]::Ldc_I4_0 }
  $il.Append([Mono.Cecil.Cil.Instruction]::Create($op))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Newobj, $vtCtor))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
}

function Get-RuntimeTaskMethodRef {
  param(
    [Parameter(Mandatory)][Mono.Cecil.ModuleDefinition]$Module,
    [Parameter(Mandatory)][ValidateSet('CompletedTask','FromResult')][string]$Kind
  )
  $refRuntime = $Module.AssemblyReferences | Where-Object { $_.Name -eq 'System.Runtime' } | Select-Object -First 1
  if ($null -eq $refRuntime) { throw "System.Runtime reference missing from main module" }
  $tTask = New-Object Mono.Cecil.TypeReference('System.Threading.Tasks', 'Task', $Module, $refRuntime, $false)
  if ($Kind -eq 'CompletedTask') {
    $mr = New-Object Mono.Cecil.MethodReference('get_CompletedTask', $tTask, $tTask)
    $mr.HasThis = $false
    return $mr
  }
  $tTask1 = New-Object Mono.Cecil.TypeReference('System.Threading.Tasks', 'Task`1', $Module, $refRuntime, $false)
  $gpDef = New-Object Mono.Cecil.GenericParameter($tTask1)
  $tTask1.GenericParameters.Add($gpDef)
  $mrOpen = New-Object Mono.Cecil.MethodReference('FromResult', $tTask1, $tTask)
  $mrOpen.HasThis = $false
  $mgp = New-Object Mono.Cecil.GenericParameter($mrOpen)
  $mrOpen.GenericParameters.Add($mgp)
  $retInst = New-Object Mono.Cecil.GenericInstanceType($tTask1)
  $retInst.GenericArguments.Add($mgp)
  $mrOpen.ReturnType = $retInst
  $mrOpen.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($mgp)))
  return $mrOpen
}

function Replace-MethodWithCompletedTask {
  param(
    [Parameter(Mandatory)][Mono.Cecil.ModuleDefinition]$Module,
    [Parameter(Mandatory)][Mono.Cecil.MethodDefinition]$Method
  )
  $getCompletedTask = Get-RuntimeTaskMethodRef -Module $Module -Kind 'CompletedTask'
  $b = Clear-MethodBody $Method
  $il = $b.GetILProcessor()
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Call, $getCompletedTask))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
}

function Expand-ShortBranches {
  param([Parameter(Mandatory)][Mono.Cecil.MethodDefinition[]]$Methods)
  $longMap = @{}
  foreach ($f in [Mono.Cecil.Cil.OpCodes].GetFields([System.Reflection.BindingFlags]::Public -bor [System.Reflection.BindingFlags]::Static)) {
    $opVal = $f.GetValue($null)
    if ($opVal.OpCodeType -eq [Mono.Cecil.Cil.OpCodeType]::Macro -and $opVal.Name.EndsWith('_S')) {
      $baseName = $opVal.Name.Substring(0, $opVal.Name.Length - 2)
      $baseField = [Mono.Cecil.Cil.OpCodes].GetField($baseName)
      if ($null -ne $baseField) { $longMap[$opVal.Name] = $baseField.GetValue($null) }
    }
  }
  foreach ($m in $Methods) {
    if (-not $m.HasBody) { continue }
    foreach ($ins in $m.Body.Instructions) {
      if ($longMap.ContainsKey($ins.OpCode.Name)) {
        $ins.OpCode = $longMap[$ins.OpCode.Name]
      }
    }
  }
}

# Build HardeningCrypto + DataBlob directly INSIDE the main module (zero external DLL, zero deps.json dependency!)
function Get-OrCreateInlinedHardeningCrypto {
  param(
    [Parameter(Mandatory)][Mono.Cecil.ModuleDefinition]$Module,
    [Parameter(Mandatory)][Mono.Cecil.AssemblyDefinition]$HelperAsm
  )
  $existing = $Module.GetType('Snap.Hutao.Remastered.Hardening.HardeningCrypto')
  if ($null -ne $existing) { return $existing }

  $refRuntime = $Module.AssemblyReferences | Where-Object { $_.Name -eq 'System.Runtime' } | Select-Object -First 1
  $refInterop = $Module.AssemblyReferences | Where-Object { $_.Name -eq 'System.Runtime.InteropServices' } | Select-Object -First 1
  if ($null -eq $refRuntime -or $null -eq $refInterop) {
    throw "Required .NET reference assemblies missing from main module (System.Runtime / System.Runtime.InteropServices)."
  }

  $srcType = $HelperAsm.MainModule.GetType('Snap.Hutao.Remastered.Hardening.HardeningCrypto')
  $srcBlob = $srcType.NestedTypes | Where-Object { $_.Name -eq 'DataBlob' } | Select-Object -First 1

  # Create HardeningCrypto type (and optional nested DataBlob struct if present)
  $tAttrs = [Mono.Cecil.TypeAttributes]([int][Mono.Cecil.TypeAttributes]::Public -bor [int][Mono.Cecil.TypeAttributes]::Abstract -bor [int][Mono.Cecil.TypeAttributes]::Sealed -bor [int][Mono.Cecil.TypeAttributes]::BeforeFieldInit)
  $dstType = New-Object Mono.Cecil.TypeDefinition('Snap.Hutao.Remastered.Hardening', 'HardeningCrypto', $tAttrs, $Module.TypeSystem.Object)
  $Module.Types.Add($dstType)

  $fieldMap = @{}
  $dstBlob = $null
  if ($null -ne $srcBlob) {
    $bAttrs = [Mono.Cecil.TypeAttributes]([int][Mono.Cecil.TypeAttributes]::NestedPrivate -bor [int][Mono.Cecil.TypeAttributes]::SequentialLayout -bor [int][Mono.Cecil.TypeAttributes]::Sealed -bor [int][Mono.Cecil.TypeAttributes]::BeforeFieldInit)
    $dstBlob = New-Object Mono.Cecil.TypeDefinition('', 'DataBlob', $bAttrs, (New-Object Mono.Cecil.TypeReference('System', 'ValueType', $Module, $refRuntime, $false)))
    $dstType.NestedTypes.Add($dstBlob)
    foreach ($f in $srcBlob.Fields) {
      $ft = if ($f.FieldType.FullName -eq 'System.Int32') { $Module.TypeSystem.Int32 } else { $Module.TypeSystem.IntPtr }
      $nf = New-Object Mono.Cecil.FieldDefinition($f.Name, $f.Attributes, $ft)
      $dstBlob.Fields.Add($nf)
      $fieldMap[$f.FullName] = $nf
    }
  }

  foreach ($f in $srcType.Fields) {
    $ft = switch ($f.FieldType.FullName) {
      'System.String' { $Module.TypeSystem.String }
      'System.UInt32' { $Module.TypeSystem.UInt32 }
      default { throw "Unexpected field type on HardeningCrypto: $($f.FieldType.FullName)" }
    }
    $nf = New-Object Mono.Cecil.FieldDefinition($f.Name, $f.Attributes, $ft)
    if ($f.HasConstant) { $nf.Constant = $f.Constant }
    $dstType.Fields.Add($nf)
    $fieldMap[$f.FullName] = $nf
  }

  # Helper: map external TypeReference from System.Private.CoreLib -> System.Runtime / Interop / ComponentModel
  function Map-ExternalType([Mono.Cecil.TypeReference]$tr) {
    if ($null -eq $tr) { return $null }
    if ($tr.FullName -eq $srcType.FullName) { return $dstType }
    if ($null -ne $srcBlob -and $tr.FullName -eq $srcBlob.FullName) { return $dstBlob }
    if ($tr -is [Mono.Cecil.ByReferenceType]) {
      return (New-Object Mono.Cecil.ByReferenceType((Map-ExternalType $tr.ElementType)))
    }
    if ($tr -is [Mono.Cecil.ArrayType]) {
      return (New-Object Mono.Cecil.ArrayType((Map-ExternalType $tr.ElementType)))
    }
    switch ($tr.FullName) {
      'System.Void'    { return $Module.TypeSystem.Void }
      'System.Boolean' { return $Module.TypeSystem.Boolean }
      'System.Byte'    { return $Module.TypeSystem.Byte }
      'System.Int32'   { return $Module.TypeSystem.Int32 }
      'System.UInt32'  { return $Module.TypeSystem.UInt32 }
      'System.IntPtr'  { return $Module.TypeSystem.IntPtr }
      'System.String'  { return $Module.TypeSystem.String }
      'System.Object'  { return $Module.TypeSystem.Object }
    }
    $targetScope = switch ($tr.Namespace) {
      'System.Runtime.InteropServices' { $refInterop }
      default                          { $refRuntime }
    }
    return (New-Object Mono.Cecil.TypeReference($tr.Namespace, $tr.Name, $Module, $targetScope, $tr.IsValueType))
  }

  # Ensure P/Invoke ModuleReferences exist
  $modRefs = @{}
  foreach ($dllName in @('crypt32.dll', 'kernel32.dll')) {
    $mr = $Module.ModuleReferences | Where-Object { $_.Name -eq $dllName } | Select-Object -First 1
    if ($null -eq $mr) {
      $mr = New-Object Mono.Cecil.ModuleReference($dllName)
      $Module.ModuleReferences.Add($mr)
    }
    $modRefs[$dllName] = $mr
  }

  # First pass: create all MethodDefinitions (P/Invoke + managed)
  $methodMap = @{}
  foreach ($m in $srcType.Methods) {
    $nm = New-Object Mono.Cecil.MethodDefinition($m.Name, $m.Attributes, (Map-ExternalType $m.ReturnType))
    $nm.ImplAttributes = $m.ImplAttributes
    foreach ($p in $m.Parameters) {
      $nm.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($p.Name, $p.Attributes, (Map-ExternalType $p.ParameterType))))
    }
    if ($m.HasPInvokeInfo) {
      $pi = $m.PInvokeInfo
      $nm.PInvokeInfo = New-Object Mono.Cecil.PInvokeInfo($pi.Attributes, $pi.EntryPoint, $modRefs[$pi.Module.Name])
    }
    $dstType.Methods.Add($nm)
    $methodMap[$m.FullName] = $nm
  }

  function Map-ExternalMethod([Mono.Cecil.MethodReference]$mr) {
    if ($methodMap.ContainsKey($mr.FullName)) { return $methodMap[$mr.FullName] }
    $nm = New-Object Mono.Cecil.MethodReference($mr.Name, (Map-ExternalType $mr.ReturnType), (Map-ExternalType $mr.DeclaringType))
    $nm.HasThis = $mr.HasThis
    $nm.ExplicitThis = $mr.ExplicitThis
    $nm.CallingConvention = $mr.CallingConvention
    foreach ($p in $mr.Parameters) {
      $nm.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($p.Name, $p.Attributes, (Map-ExternalType $p.ParameterType))))
    }
    return $nm
  }

  # Second pass: clone IL bodies, variables, and exception handlers
  foreach ($m in $srcType.Methods) {
    if (-not $m.HasBody) { continue }
    $dm = $methodMap[$m.FullName]
    $sb = $m.Body
    $db = $dm.Body
    $db.InitLocals = $sb.InitLocals
    $db.MaxStackSize = [Math]::Max($sb.MaxStackSize, 8)
    foreach ($v in $sb.Variables) {
      $db.Variables.Add((New-Object Mono.Cecil.Cil.VariableDefinition((Map-ExternalType $v.VariableType))))
    }
    $insMap = @{}
    $il = $db.GetILProcessor()
    foreach ($si in $sb.Instructions) {
      $op = $si.OpCode
      $newIns = [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Nop)
      $newIns.OpCode = $op
      if ($null -eq $si.Operand) {
        $newIns.Operand = $null
      } elseif ($si.Operand -is [Mono.Cecil.Cil.Instruction]) {
        $newIns.Operand = $null
      } elseif ($si.Operand -is [Mono.Cecil.Cil.VariableDefinition]) {
        $newIns.Operand = $db.Variables[$si.Operand.Index]
      } elseif ($si.Operand -is [Mono.Cecil.ParameterDefinition]) {
        $newIns.Operand = $dm.Parameters[$si.Operand.Index]
      } elseif ($si.Operand -is [Mono.Cecil.FieldReference]) {
        if ($fieldMap.ContainsKey($si.Operand.FullName)) {
          $newIns.Operand = $fieldMap[$si.Operand.FullName]
        } else {
          $newIns.Operand = New-Object Mono.Cecil.FieldReference($si.Operand.Name, (Map-ExternalType $si.Operand.FieldType), (Map-ExternalType $si.Operand.DeclaringType))
        }
      } elseif ($si.Operand -is [Mono.Cecil.MethodReference]) {
        $newIns.Operand = Map-ExternalMethod $si.Operand
      } elseif ($si.Operand -is [Mono.Cecil.TypeReference]) {
        $newIns.Operand = Map-ExternalType $si.Operand
      } else {
        $newIns.Operand = $si.Operand
      }
      $insMap[$si] = $newIns
      $il.Append($newIns)
    }
    # Fix branch targets
    foreach ($si in $sb.Instructions) {
      if ($si.Operand -is [Mono.Cecil.Cil.Instruction]) {
        $insMap[$si].Operand = $insMap[$si.Operand]
      }
    }
    # Copy exception handlers
    foreach ($sh in $sb.ExceptionHandlers) {
      $dh = New-Object Mono.Cecil.Cil.ExceptionHandler($sh.HandlerType)
      if ($null -ne $sh.TryStart)     { $dh.TryStart     = $insMap[$sh.TryStart] }
      if ($null -ne $sh.TryEnd)       { $dh.TryEnd       = $insMap[$sh.TryEnd] }
      if ($null -ne $sh.HandlerStart) { $dh.HandlerStart = $insMap[$sh.HandlerStart] }
      if ($null -ne $sh.HandlerEnd)   { $dh.HandlerEnd   = $insMap[$sh.HandlerEnd] }
      if ($null -ne $sh.FilterStart)  { $dh.FilterStart  = $insMap[$sh.FilterStart] }
      if ($null -ne $sh.CatchType)    { $dh.CatchType    = Map-ExternalType $sh.CatchType }
      $db.ExceptionHandlers.Add($dh)
    }
  }
  Expand-ShortBranches -Methods @($dstType.Methods)

  return $dstType
}

function Get-RuntimeStringEqualityRef {
  param([Parameter(Mandatory)][Mono.Cecil.ModuleDefinition]$Module)
  $mr = New-Object Mono.Cecil.MethodReference('op_Equality', $Module.TypeSystem.Boolean, $Module.TypeSystem.String)
  $mr.HasThis = $false
  $mr.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($Module.TypeSystem.String)))
  $mr.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($Module.TypeSystem.String)))
  return $mr
}

function Get-RuntimeObjectToStringRef {
  param([Parameter(Mandatory)][Mono.Cecil.ModuleDefinition]$Module)
  $mr = New-Object Mono.Cecil.MethodReference('ToString', $Module.TypeSystem.String, $Module.TypeSystem.Object)
  $mr.HasThis = $true
  return $mr
}

function Get-OrCreateCookieConvertBridge {
  param(
    [Parameter(Mandatory)][Mono.Cecil.ModuleDefinition]$Module,
    [Parameter(Mandatory)][Mono.Cecil.AssemblyDefinition]$HelperAsm
  )
  $existing = $Module.GetType('Snap.Hutao.Remastered.Hardening.CookieConvertBridge')
  if ($null -ne $existing) {
    return @{
      Type = $existing
      ToProtected = ($existing.Methods | Where-Object { $_.Name -eq 'ToProtected' } | Select-Object -First 1)
      FromProtected = ($existing.Methods | Where-Object { $_.Name -eq 'FromProtected' } | Select-Object -First 1)
    }
  }

  # Inline HardeningCrypto directly inside main module (ZERO external DLL / deps.json dependency!)
  $hcType = Get-OrCreateInlinedHardeningCrypto -Module $Module -HelperAsm $HelperAsm
  $mProtectStr = $hcType.Methods | Where-Object { $_.Name -eq 'ProtectString' } | Select-Object -First 1
  $mUnprotectStr = $hcType.Methods | Where-Object { $_.Name -eq 'UnprotectString' } | Select-Object -First 1

  $tCookie = Find-TypeBySuffix -Module $Module -Suffix 'Web.Hoyolab.Cookie'
  $mParse = $Module.ImportReference(($tCookie.Methods | Where-Object { $_.Name -eq 'Parse' -and $_.Parameters.Count -eq 1 -and $_.IsStatic } | Select-Object -First 1))
  $mToStr = Get-RuntimeObjectToStringRef -Module $Module

  $tAttrs = [Mono.Cecil.TypeAttributes]([int][Mono.Cecil.TypeAttributes]::Public -bor [int][Mono.Cecil.TypeAttributes]::Abstract -bor [int][Mono.Cecil.TypeAttributes]::Sealed -bor [int][Mono.Cecil.TypeAttributes]::BeforeFieldInit)
  $bridge = New-Object Mono.Cecil.TypeDefinition('Snap.Hutao.Remastered.Hardening', 'CookieConvertBridge', $tAttrs, $Module.TypeSystem.Object)
  $Module.Types.Add($bridge)

  $mAttrs = [Mono.Cecil.MethodAttributes]([int][Mono.Cecil.MethodAttributes]::Public -bor [int][Mono.Cecil.MethodAttributes]::Static -bor [int][Mono.Cecil.MethodAttributes]::HideBySig)

  $mTo = New-Object Mono.Cecil.MethodDefinition('ToProtected', $mAttrs, $Module.TypeSystem.String)
  $mTo.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition('cookie', [Mono.Cecil.ParameterAttributes]::None, $tCookie)))
  $ilTo = $mTo.Body.GetILProcessor()
  $toNonNull = [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_0)
  $ilTo.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_0))
  $ilTo.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Brtrue_S, $toNonNull))
  $ilTo.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldnull))
  $ilTo.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
  $ilTo.Append($toNonNull)
  $ilTo.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Callvirt, $mToStr))
  $ilTo.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Call, $mProtectStr))
  $ilTo.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
  $bridge.Methods.Add($mTo)

  $mFrom = New-Object Mono.Cecil.MethodDefinition('FromProtected', $mAttrs, $tCookie)
  $mFrom.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition('s', [Mono.Cecil.ParameterAttributes]::None, $Module.TypeSystem.String)))
  $ilF = $mFrom.Body.GetILProcessor()
  $fromNonNull = [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_0)
  $ilF.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_0))
  $ilF.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Brtrue_S, $fromNonNull))
  $ilF.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldnull))
  $ilF.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
  $ilF.Append($fromNonNull)
  $ilF.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Call, $mUnprotectStr))
  $ilF.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Call, $mParse))
  $ilF.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
  $bridge.Methods.Add($mFrom)

  return @{ Type = $bridge; ToProtected = $mTo; FromProtected = $mFrom }
}

function Replace-MethodWithOfflineHutaoResponse {
  param(
    [Parameter(Mandatory)][Mono.Cecil.ModuleDefinition]$Module,
    [Parameter(Mandatory)][Mono.Cecil.MethodDefinition]$Method,
    [string]$Message = '本地离线模式：原胡桃中心服务已停用',
    [int]$Code = -1
  )
  $ret = $Method.ReturnType
  if (-not ($ret -is [Mono.Cecil.GenericInstanceType]) -or $ret.ElementType.Name -ne 'ValueTask`1') {
    throw "Method $($Method.DeclaringType.Name).$($Method.Name) return type is not ValueTask<T>: $($ret.FullName)"
  }
  $inner = $ret.GenericArguments[0]
  $vtCtorClosed = New-Object Mono.Cecil.MethodReference('.ctor', $Module.TypeSystem.Void, $ret)
  $vtCtorClosed.HasThis = $true
  $vtCtorClosed.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($ret.ElementType.GenericParameters[0])))

  $body = Clear-MethodBody $Method
  $ilp = $body.GetILProcessor()

  if ($inner.FullName -eq 'Snap.Hutao.Remastered.Web.Hutao.Response.HutaoResponse') {
    $respDef = $inner.Resolve()
    $ctorDef = $respDef.Methods | Where-Object { $_.IsConstructor -and -not $_.IsStatic -and $_.Parameters.Count -eq 3 } | Select-Object -First 1
    $ctorRef = $Module.ImportReference($ctorDef)
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4, $Code))
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldstr, $Message))
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldnull))
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Newobj, $ctorRef))
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Newobj, $vtCtorClosed))
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
    return
  }

  if ($inner -is [Mono.Cecil.GenericInstanceType] -and $inner.ElementType.FullName -eq 'Snap.Hutao.Remastered.Web.Hutao.Response.HutaoResponse`1') {
    $tData = $inner.GenericArguments[0]
    $ctorDef = $inner.ElementType.Resolve().Methods | Where-Object { $_.IsConstructor -and -not $_.IsStatic -and $_.Parameters.Count -eq 4 } | Select-Object -First 1
    $ctorRef = New-Object Mono.Cecil.MethodReference('.ctor', $Module.TypeSystem.Void, $inner)
    $ctorRef.HasThis = $true
    foreach ($p in $ctorDef.Parameters) {
      $ctorRef.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($p.ParameterType)))
    }
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4, $Code))
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldstr, $Message))
    if ($tData.IsValueType -or ($tData.IsGenericInstance -and $tData.Resolve().IsValueType)) {
      $dataVar = New-Object Mono.Cecil.Cil.VariableDefinition($tData)
      $body.Variables.Add($dataVar)
      $body.InitLocals = $true
      $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloca_S, $dataVar))
      $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Initobj, $tData))
      $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_S, $dataVar))
    } else {
      $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldnull))
    }
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldnull))
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Newobj, $ctorRef))
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Newobj, $vtCtorClosed))
    $ilp.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
    return
  }

  throw "Unsupported HutaoResponse return type on $($Method.DeclaringType.Name).$($Method.Name): $($inner.FullName)"
}
