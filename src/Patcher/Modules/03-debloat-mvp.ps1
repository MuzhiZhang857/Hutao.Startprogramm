# Module 03: Debloat MVP (Disable Hutao central services cleanly, hide offline status, protect local repos)
param()

function Invoke-PatchDebloatMvp {
  param(
    [Parameter(Mandatory)][Mono.Cecil.ModuleDefinition]$Module,
    [Parameter(Mandatory)][Mono.Cecil.AssemblyDefinition]$HelperAsm
  )
  Write-Host "[03-debloat-mvp] Applying Hutao central service removal (MVP)..."
  $msg = '本地离线模式：原胡桃中心服务已停用'
  $code = -1

  # 1. HutaoUserOptions.InitializeAsync -> loginEvent.Set(); infoEvent.Set(); return default(ValueTask);
  #    Prevents startup network call AND prevents WaitUserInfoInitializationAsync deadlock.
  $tHUO = Find-TypeBySuffix -Module $Module -Suffix 'Service.Hutao.HutaoUserOptions'
  $mHUOInit = Find-MethodExact -Type $tHUO -Name 'InitializeAsync' -ParamCount 1
  $fLoginEv = $tHUO.Fields | Where-Object { $_.Name -eq 'loginEvent' } | Select-Object -First 1
  $fInfoEv = $tHUO.Fields | Where-Object { $_.Name -eq 'infoEvent' } | Select-Object -First 1
  if ($null -eq $fLoginEv -or $null -eq $fInfoEv) { throw "HutaoUserOptions loginEvent/infoEvent not found" }
  $mSet = $Module.ImportReference(($fLoginEv.FieldType.Resolve().Methods | Where-Object { $_.Name -eq 'Set' -and $_.Parameters.Count -eq 0 } | Select-Object -First 1))
  $b = Clear-MethodBody $mHUOInit
  $vtVar = New-Object Mono.Cecil.Cil.VariableDefinition($mHUOInit.ReturnType)
  $b.Variables.Add($vtVar); $b.InitLocals = $true
  $il = $b.GetILProcessor()
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_0))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldfld, $fLoginEv))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Callvirt, $mSet))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_0))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldfld, $fInfoEv))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Callvirt, $mSet))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloca_S, $vtVar))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Initobj, $mHUOInit.ReturnType))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_S, $vtVar))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
  Write-Host "[03-debloat-mvp] Patched HutaoUserOptions.InitializeAsync (no deadlock)."

  # 2. UpdateService.CheckUpdateAsync -> ValueTask.FromResult(new CheckUpdateResult { Kind = AlreadyUpdated }) + set UpdateInfo
  #    UpdateService.TriggerUpdateAsync -> return default(ValueTask)
  $tUpd = Find-TypeBySuffix -Module $Module -Suffix 'Service.Update.UpdateService'
  $tChkRes = Find-TypeBySuffix -Module $Module -Suffix 'Service.Update.CheckUpdateResult'
  $mChkCtor = $tChkRes.Methods | Where-Object { $_.IsConstructor -and -not $_.IsStatic -and $_.Parameters.Count -eq 0 } | Select-Object -First 1
  $mSetKind = $tChkRes.Methods | Where-Object { $_.Name -eq 'set_Kind' } | Select-Object -First 1
  $mSetUpdInfo = $tUpd.Methods | Where-Object { $_.Name -eq 'set_UpdateInfo' } | Select-Object -First 1
  $mChk = Find-MethodExact -Type $tUpd -Name 'CheckUpdateAsync' -ParamCount 1
  $mTrig = Find-MethodExact -Type $tUpd -Name 'TriggerUpdateAsync' -ParamCount 3

  # CheckUpdateResultKind.AlreadyUpdated = 3
  $vtChkType = $mChk.ReturnType
  $vtChkCtor = New-Object Mono.Cecil.MethodReference('.ctor', $Module.TypeSystem.Void, $vtChkType)
  $vtChkCtor.HasThis = $true
  $vtChkCtor.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($vtChkType.ElementType.GenericParameters[0])))

  $b = Clear-MethodBody $mChk
  $vRes = New-Object Mono.Cecil.Cil.VariableDefinition($tChkRes)
  $b.Variables.Add($vRes); $b.InitLocals = $true
  $il = $b.GetILProcessor()
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_0))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldstr, '本地离线维护版（已禁用远程更新检查）'))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Call, $mSetUpdInfo))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Newobj, $mChkCtor))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Dup))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4_3)) # AlreadyUpdated
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Callvirt, $mSetKind))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Newobj, $vtChkCtor))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
  Replace-MethodWithDefault -Method $mTrig
  Write-Host "[03-debloat-mvp] Patched UpdateService (disabled remote update checks)."

  # 3. RepositoryCatalogService:
  #    - FetchOnlineAsync -> Task.FromResult(default(ImmutableArray<GitRepository>)) => instant BuiltInRepositoryCatalog fallback
  #    - SetConnectionStateAsync -> COMPLETELY HIDE offline status (Task.CompletedTask: IsOffline stays false, no InfoBar, no retry!)
  $tRepo = Find-TypeBySuffix -Module $Module -Suffix 'Service.Git.RepositoryCatalogService'
  $mFetch = Find-MethodExact -Type $tRepo -Name 'FetchOnlineAsync' -ParamCount 1
  $mSetConn = Find-MethodExact -Type $tRepo -Name 'SetConnectionStateAsync' -ParamCount 2

  $taskRet = $mFetch.ReturnType # Task<ImmutableArray<GitRepository>>
  $immArrType = $taskRet.GenericArguments[0]
  $fromResultOpen = Get-RuntimeTaskMethodRef -Module $Module -Kind 'FromResult'
  $fromResultRef = New-Object Mono.Cecil.GenericInstanceMethod($fromResultOpen)
  $fromResultRef.GenericArguments.Add($immArrType)

  $b = Clear-MethodBody $mFetch
  $vArr = New-Object Mono.Cecil.Cil.VariableDefinition($immArrType)
  $b.Variables.Add($vArr); $b.InitLocals = $true
  $il = $b.GetILProcessor()
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloca_S, $vArr))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Initobj, $immArrType))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_S, $vArr))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Call, $fromResultRef))
  $il.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))

  Replace-MethodWithCompletedTask -Module $Module -Method $mSetConn
  Write-Host "[03-debloat-mvp] Patched RepositoryCatalogService (zero retry, offline status completely hidden)."

  # 4. Protect local Snap.ContentDelivery (7.3.0) inside GitRepositoryService:
  #    In EnsureRepositoryAsync, if name == "Snap.ContentDelivery" and IsUsableRepository(directory) -> return (true, directory) immediately
  #    (Never touch origin, never Reset(Hard), never Delete!)
  $tGit = Find-TypeBySuffix -Module $Module -Suffix '.Service.Git.GitRepositoryService'
  $mEnsure = Find-MethodExact -Type $tGit -Name 'EnsureRepository' -ParamCount 5
  $mIsUsable = Find-MethodExact -Type $tGit -Name 'IsUsableRepository' -ParamCount 1
  # Patch EnsureRepository itself: if info.Name == "Snap.ContentDelivery" && IsUsableRepository(directory) -> return new ValueResult<bool, ValueDirectory>(true, directory)
  # Wait: info is param 3 (ldarg.3), directory is param 2 (ldarg.2)
  $tGitInfo = $mEnsure.Parameters[2].ParameterType.Resolve()
  $mGetName = $tGitInfo.Methods | Where-Object { $_.Name -eq 'get_Name' } | Select-Object -First 1
  $strEq = Get-RuntimeStringEqualityRef -Module $Module
  $vrType = $mEnsure.ReturnType # ValueResult<bool, ValueDirectory>
  $vdType = $vrType.GenericArguments[1]
  $vdImplicit = $Module.ImportReference(($vdType.Resolve().Methods | Where-Object { $_.Name -eq 'op_Implicit' -and $_.Parameters[0].ParameterType.FullName -eq 'System.String' -and $_.ReturnType.FullName -eq $vdType.FullName } | Select-Object -First 1))
  $vrCtor = New-Object Mono.Cecil.MethodReference('.ctor', $Module.TypeSystem.Void, $vrType)
  $vrCtor.HasThis = $true
  $vrCtor.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($vrType.ElementType.GenericParameters[0])))
  $vrCtor.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($vrType.ElementType.GenericParameters[1])))

  $firstOrig = $mEnsure.Body.Instructions[0]
  $ilG = $mEnsure.Body.GetILProcessor()
  $guardIns = @(
    [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_3),
    [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Callvirt, $mGetName),
    [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldstr, 'Snap.ContentDelivery'),
    [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Call, $strEq),
    [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Brfalse, $firstOrig),
    [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_2),
    [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Call, $mIsUsable),
    [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Brfalse, $firstOrig),
    [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4_1),
    [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_2),
    [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Call, $vdImplicit),
    [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Newobj, $vrCtor),
    [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret)
  )
  foreach ($gi in $guardIns) { $ilG.InsertBefore($firstOrig, $gi) }
  Expand-ShortBranches -Methods @($mEnsure)
  Write-Host "[03-debloat-mvp] Patched GitRepositoryService.EnsureRepository (protects local Snap.ContentDelivery)."

  # 5. HutaoAsAService.GetHutaoAnnouncementCollectionAsync -> return default (KEEP Mihoyo AnnouncementService intact!)
  #    AND patch AnnouncementViewModel.InitializeHutaoAnnouncementAsync -> return ValueTask<bool>(true)
  #    so it NEVER triggers the yellow "网络连接失败，将在网络恢复后自动重试。" warning!
  $tHaaS = Find-TypeBySuffix -Module $Module -Suffix 'Service.Hutao.HutaoAsAService'
  $mGetAnn = Find-MethodExact -Type $tHaaS -Name 'GetHutaoAnnouncementCollectionAsync' -ParamCount 1
  Replace-MethodWithDefault -Method $mGetAnn

  $tAnnVM = Find-TypeBySuffix -Module $Module -Suffix 'ViewModel.Home.AnnouncementViewModel'
  $mInitHutaoAnn = Find-MethodExact -Type $tAnnVM -Name 'InitializeHutaoAnnouncementAsync' -ParamCount 1
  Replace-MethodWithValueTaskBool -Module $Module -Method $mInitHutaoAnn -Value $true

  # Silence HutaoCloudStatisticsViewModel.LoadAsync (no dead cloud stats call on Gacha Log page)
  $tCloudStatVM = Find-TypeBySuffix -Module $Module -Suffix 'ViewModel.GachaLog.HutaoCloudStatisticsViewModel'
  $mCloudStatLoad = Find-MethodExact -Type $tCloudStatVM -Name 'LoadAsync' -ParamCount 0
  Replace-MethodWithCompletedTask -Module $Module -Method $mCloudStatLoad

  # Silence offline Hutao center sentinel errors (-1, OfflineMessage) inside DefaultResponseValidator & TypedResponseValidator<T>
  # Real Mihoyo API errors remain 100% visible!
  $tResp = Find-TypeBySuffix -Module $Module -Suffix 'Web.Response.Response'
  $mGetRetCode = $tResp.Methods | Where-Object { $_.Name -eq 'get_ReturnCode' } | Select-Object -First 1
  $mGetMsg = $tResp.Methods | Where-Object { $_.Name -eq 'get_Message' } | Select-Object -First 1
  $mStrEq = Get-RuntimeStringEqualityRef -Module $Module
  foreach ($valSpec in @(
    @{ TypeSuffix = 'Web.Response.DefaultResponseValidator'; MethodName = 'TryValidate'; IsGeneric = $false },
    @{ TypeSuffix = 'Web.Response.TypedResponseValidator`1'; MethodName = 'TryValidate'; IsGeneric = $true }
  )) {
    $tv = Find-TypeBySuffix -Module $Module -Suffix $valSpec.TypeSuffix
    $mv = @($tv.Methods | Where-Object { $_.Name -eq $valSpec.MethodName -and $_.Parameters.Count -eq 1 })[0]
    $firstIns = $mv.Body.Instructions[0]
    $ilv = $mv.Body.GetILProcessor()
    $gIns = @(
      [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_1),
      [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Callvirt, $mGetRetCode),
      [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4, $code),
      [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Bne_Un, $firstIns),
      [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldarg_1),
      [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Callvirt, $mGetMsg),
      [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldstr, $msg),
      [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Call, $mStrEq),
      [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Brfalse, $firstIns),
      [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4_0),
      [Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret)
    )
    foreach ($x in $gIns) { $ilv.InsertBefore($firstIns, $x) }
    Expand-ShortBranches -Methods @($mv)
  }
  Write-Host "[03-debloat-mvp] Patched HutaoAnnouncements/CloudStats/ResponseValidators (zero fake warnings & red -1 popups)."

  # 6. Short-circuit dead Hutao Web clients to valid offline HutaoResponse (-1, OfflineMessage)
  $patchedClientMethods = 0
  $clientSuffixes = @(
    'Web.Hutao.HutaoInfrastructureClient',
    'Web.Hutao.HutaoPassportClient',
    'Web.Hutao.HutaoAsAService.HutaoAsAServiceClient',
    'Web.Hutao.GachaLog.HomaGachaLogClient',
    'Web.Hutao.SpiralAbyss.HutaoSpiralAbyssClient',
    'Web.Hutao.RoleCombat.HutaoRoleCombatClient',
    'Web.Hutao.Strategy.HutaoStrategyClient',
    'Web.Hutao.Redeem.HutaoRedeemCodeClient'
  )
  foreach ($suffix in $clientSuffixes) {
    $tc = Find-TypeBySuffix -Module $Module -Suffix $suffix
    foreach ($mm in $tc.Methods) {
      if (-not $mm.IsPublic -or $mm.IsConstructor -or $mm.IsStatic -or -not $mm.HasBody) { continue }
      $rt = $mm.ReturnType
      if ($rt -is [Mono.Cecil.GenericInstanceType] -and $rt.ElementType.Name -eq 'ValueTask`1') {
        $arg0 = $rt.GenericArguments[0]
        if ($arg0.FullName -eq 'Snap.Hutao.Remastered.Web.Hutao.Response.HutaoResponse' -or ($arg0 -is [Mono.Cecil.GenericInstanceType] -and $arg0.ElementType.FullName -eq 'Snap.Hutao.Remastered.Web.Hutao.Response.HutaoResponse`1')) {
          Replace-MethodWithOfflineHutaoResponse -Module $Module -Method $mm -Message $msg -Code $code
          $patchedClientMethods++
        } elseif ($arg0.FullName -eq 'System.Boolean') {
          # e.g., HutaoInfrastructureClient.IsReachableAsync -> ValueTask<bool>(false)
          $vtBoolCtor = New-Object Mono.Cecil.MethodReference('.ctor', $Module.TypeSystem.Void, $rt)
          $vtBoolCtor.HasThis = $true
          $vtBoolCtor.Parameters.Add((New-Object Mono.Cecil.ParameterDefinition($rt.ElementType.GenericParameters[0])))
          $bb = Clear-MethodBody $mm
          $ilb = $bb.GetILProcessor()
          $ilb.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldc_I4_0))
          $ilb.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Newobj, $vtBoolCtor))
          $ilb.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
          $patchedClientMethods++
        }
      } elseif ($mm.Name -eq 'GetAllGitRepositoriesAsync' -and $rt -is [Mono.Cecil.GenericInstanceType] -and $rt.ElementType.Name -eq 'Task`1') {
        # Return Task.FromResult(default(ImmutableArray<GitRepository>))
        $gArg = $rt.GenericArguments[0]
        $frOpen = Get-RuntimeTaskMethodRef -Module $Module -Kind 'FromResult'
        $frRef = New-Object Mono.Cecil.GenericInstanceMethod($frOpen)
        $frRef.GenericArguments.Add($gArg)
        $bg = Clear-MethodBody $mm
        $vg = New-Object Mono.Cecil.Cil.VariableDefinition($gArg)
        $bg.Variables.Add($vg); $bg.InitLocals = $true
        $ilg2 = $bg.GetILProcessor()
        $ilg2.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloca_S, $vg))
        $ilg2.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Initobj, $gArg))
        $ilg2.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ldloc_S, $vg))
        $ilg2.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Call, $frRef))
        $ilg2.Append([Mono.Cecil.Cil.Instruction]::Create([Mono.Cecil.Cil.OpCodes]::Ret))
        $patchedClientMethods++
      }
    }
  }
  Write-Host "[03-debloat-mvp] Patched $patchedClientMethods Hutao central Web client method(s)."
}
