# Module 01: StopLoss (3 experience fixes)
param()

function Invoke-PatchStopLoss {
  param(
    [Parameter(Mandatory)][Mono.Cecil.ModuleDefinition]$Module
  )
  Write-Host "[01-stoploss] Applying experience stop-loss patches..."

  # 1. HutaoWallpaperClient.GetWallpaperAsync -> return default(ValueTask<Response<Wallpaper>>)
  $tWall = Find-TypeBySuffix -Module $Module -Suffix 'HutaoWallpaperClient'
  $mGetWall = Find-MethodExact -Type $tWall -Name 'GetWallpaperAsync' -ParamCount 2
  Replace-MethodWithDefault -Method $mGetWall

  # 2. ServerDomainService.TryAutoFallback -> no-op
  $tDomain = Find-TypeBySuffix -Module $Module -Suffix 'Snap.Hutao.Remastered.Web.ServerDomainService'
  $mFallback = Find-MethodExact -Type $tDomain -Name 'TryAutoFallback' -ParamCount 0
  Replace-MethodWithRet -Method $mFallback

  # 3. RepositoryCatalogService.get_ConnectionStatus -> clarified offline text
  $tRepo = Find-TypeBySuffix -Module $Module -Suffix 'RepositoryCatalogService'
  $mCs = Find-MethodExact -Type $tRepo -Name 'get_ConnectionStatus' -ParamCount 0
  $replaced = 0
  foreach ($ins in $mCs.Body.Instructions) {
    if ($ins.OpCode.Name -eq 'call' -and $ins.Operand -is [Mono.Cecil.MethodReference] -and $ins.Operand.Name -eq 'get_RepositoryServerOfflineStatus') {
      $ins.OpCode = [Mono.Cecil.Cil.OpCodes]::Ldstr
      $ins.Operand = '仓库目录离线 · 重连'
      $replaced++
    }
  }
  if ($replaced -ne 1) { throw "[01-stoploss] Expected 1 offline label replacement, got $replaced" }

  Write-Host "[01-stoploss] Done (3 patches)."
}
