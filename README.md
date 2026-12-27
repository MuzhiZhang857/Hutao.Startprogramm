# Hutao.Startprogramm

**Snap.Hutao.Remastered 2.0.2.0** 本地离线维护与安全加固补丁工具集。

本项目提供基于 `Mono.Cecil` 的模块化、幂等、可复现 IL 补丁流水线，以及 Release 编译的内联加密辅助库源码与安装/回滚/校验脚本，用于在原上游停服后继续本地安全使用现有客户端。

> [!IMPORTANT]
> 本仓库仅包含补丁与安全加固脚本及辅助库源码，**不包含任何上游程序集、反编译源码、资源文件或用户数据**。
> - 非官方维护工具，仅针对用户本机合法持有的 `Snap.Hutao.Remastered 2.0.2.0` 客户端程序集进行本地修补。
> - **不修改游戏文件、不接触游戏进程、不做原生注入、不绕过米哈游风控或验证码**。
> - 不复刻或仿冒原胡桃中心通行证体系（原服务端私钥不可得）。

## 补丁阶段（Stage）

| Stage | 包含内容 |
|---|---|
| `StopLoss` | 3 项体验止血：远端壁纸静默返回默认值、禁用主备域单向锁死（`TryAutoFallback`）、仓库离线状态文案澄清 |
| `Full` | `StopLoss` + 3 项安全加固：恢复 Git TLS 证书链校验、账号 Cookie 落库本机 DPAPI 加密（`enc1:` 前缀，内联进主 DLL）、关闭 Sentry 遥测（`InitializeSentry` 返回 `null`） |
| `Mvp`（默认） | `Full` + 去胡桃中心服务入口与 v1.1 加固修复：<br>- 启动链无死锁短路（`HutaoUserOptions.InitializeAsync` 释放 `loginEvent`/`infoEvent`）<br>- 禁用远程更新检查（返回 `AlreadyUpdated`）<br>- 仓库目录零重试并彻底隐藏离线状态提示<br>- 保护本地 `Snap.ContentDelivery`（7.3.0）仓库不被覆写或重置<br>- 停用胡桃通行证、云统计、Homa 公告、攻略、兑换码客户端，并移除 DI 中冗余 `AddSentryTelemetry()`<br>- 静默离线哨兵响应（`-1`），不吞掉真实米哈游官方接口报错<br>- v1.1 修复：`AutoSignInService` 刷新 Cookie 失败时跳过该账号签到；修复 `AlphaFJ` keyed DI 注册键（`0 -> 1`）；`PluginService` 严格校验 `manifest.Id` 防路径穿越；`ScriptingViewModel` 禁用 Roslyn `AllowUnsafe` |

### 保留不变的能力

全部米哈游官方接口与本地功能均保持原样，包括：账号登录、抽卡记录拉取与导入导出、成就、角色详情、背包、养成、深渊/剧诗/危战本地记录、实时便笺、签到与自动签到、**官方游戏公告（`AnnouncementService`）**、启动游戏、本地 Wiki、插件、脚本与本地自定义 AI 配置。

## 目录结构

```text
├── src/
│   ├── Hardening/             # C# 辅助库源码（纯 IntPtr DPAPI 加密与离线响应常量）
│   └── Patcher/               # 模块化 Mono.Cecil 补丁引擎
│       ├── Invoke-Patcher.ps1 # 补丁入口（强制剥离 ReadyToRun，输出纯 IL）
│       ├── PatcherCommon.ps1  # 公共 IL 工具与 HardeningCrypto 内联逻辑
│       └── Modules/
│           ├── 01-stoploss.ps1
│           ├── 02-security.ps1
│           ├── 03-debloat-mvp.ps1
│           └── 04-fixes-v11.ps1
├── scripts/
│   ├── Build-Hardening.ps1    # 使用 PowerShell 7 内置 Roslyn Release 编译辅助库
│   ├── Build-All.ps1          # 一键构建全部阶段并可选运行校验套件
│   ├── Db-Cookie-Tool.ps1     # Userdata.db Cookie 字段 DPAPI 加/解密迁移工具（支持中文路径）
│   ├── Install-Patches.ps1    # 安全部署（检测进程、权限、自动备份与 DB 加密）
│   └── Uninstall-Patches.ps1  # 安全回滚（先解密 DB 密文，再还原原版主 DLL）
├── tests/
│   └── Verify-Patches.ps1     # PE 头、Release 标记、IL 断言、ALC 反射与中文路径沙盒 DB 往返校验
├── local-only/ (Git 忽略)     # 需自行放置官方 2.0.2.0 原版基线 DLL 与参考程序集
└── tools/cecil/ (Git 忽略)    # 需自行放置 Mono.Cecil 0.11.6
```

## 环境要求与前置准备

- **系统**：Windows 10 / 11
- **运行时**：PowerShell 7（`pwsh`）— **无需安装 .NET SDK**（辅助库通过 PowerShell 7 内置 Roslyn 编译）
- **Python 3**（仅运行 `tests/Verify-Patches.ps1` 的 `Mvp` 沙盒 SQLite 往返测试时需要）
- **本地外部依赖（不入 Git，需自行放置）**：
  1. `Mono.Cecil 0.11.6`：解压至 `tools\cecil\lib\netstandard2.0\Mono.Cecil.dll`
  2. 官方 `Snap.Hutao.Remastered 2.0.2.0` 原版主程序集：复制至 `local-only\baseline\Snap.Hutao.Remastered.dll`
     - 官方原版 SHA-256：`b1d59149f4135a672ae2ec55e1195c673123163a839c902d24147452eccb504f`
  3. 首次运行 `Build-Hardening.ps1` 时，若 `local-only\ref11\` 为空，会自动从 `-AppDir` 指定的安装目录拷贝所需的 7 个基础参考程序集（`System.Private.CoreLib.dll`、`System.Runtime.dll`、`System.Runtime.InteropServices.dll`、`System.Runtime.Extensions.dll`、`System.ComponentModel.Primitives.dll`、`netstandard.dll`、`mscorlib.dll`）。

## 快速开始

### 1. 构建并运行自动化校验

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-All.ps1 -AppDir "<胡桃安装目录>" -RunTests
```

产物输出在 `dist\hardening\`、`dist\stoploss\`、`dist\full\`、`dist\mvp\`（含 `SHA256SUMS.txt`）。

### 2. 部署补丁

请先**正常关闭**正在运行的 `Snap.Hutao.Remastered`，然后在**以管理员身份运行**的 PowerShell 中执行：

```powershell
.\scripts\Install-Patches.ps1 -Stage Mvp -AppDir "<胡桃安装目录>"
```

常用可选参数：
- `-DataDir "<数据目录>"`：显式指定包含 `Userdata.db` 的目录（默认自动从 `%LOCALAPPDATA%\SnapHutaoRemastered\settings.json` 读取 `DataFolderPath`）
- `-SkipDb`：跳过立即加密现有 `Userdata.db`（例如非提权环境或库已加密时；应用内保存账号时仍会自动加密）
- `-BackupRoot "<备份目录>"`：指定基线与回滚备份根目录（默认为仓内 `patch-backups\`）
- `-DisableNativeSentry`：同时将 `runtimeconfig.json` 中的 `Sentry.Native.IsEnabled` 设为 `false`（会自动先备份原文件）

### 3. 安全回滚至原版

先正常关闭 `Snap.Hutao.Remastered`，在管理员 PowerShell 中执行：

```powershell
.\scripts\Uninstall-Patches.ps1 -AppDir "<胡桃安装目录>"
```

脚本会校验官方基线哈希，**先将 `Userdata.db` 中的 `enc1:` 密文 Cookie 解密还原为原版可读格式**，再恢复原版 `Snap.Hutao.Remastered.dll` 并清理遗留辅助 DLL。若 `settings.json` 未记录数据目录，请显式传入 `-DataDir "<数据目录>"`（或 `-SkipDb`）。

## 关键机制与注意事项

- **单 DLL 内联设计**：`HardeningCrypto` 与 `CookieConvertBridge` 直接内联写入主程序集，避免未登记在 `deps.json` 的外置 DLL 被 CoreCLR TPA 拒绝加载。
- **`DisableRuntimeMarshalling` 约束**：主程序集启用了 `DisableRuntimeMarshalling`，`HardeningCrypto` 内所有 P/Invoke 均采用纯 `IntPtr`/`uint`/`int` + `kernel32!GetLastError()`，不使用 `SetLastError = true` 或 `Win32Exception`。
- **DPAPI 密文绑定当前 Windows 用户**：`enc1:` 密文只能由加密时的同一 Windows 账户解密。**重装系统、迁移电脑或回滚原版前，请先执行 `Uninstall-Patches.ps1` 完成解密。**
- **进程与权限保护**：安装/回滚脚本不会强杀运行中的客户端进程；检测到占用或无写入权限时会安全中止。
- **中文路径 SQLite 兼容**：`Db-Cookie-Tool.ps1` 向 `winsqlite3.dll` 的 `sqlite3_open_v2` 传入 UTF-8 NUL 结尾字节数组，无变更时跳过 `UPDATE`。
- **隐私安全**：切勿提交 `Userdata.db`、`settings.json`、`local-only/`、`patch-backups/`、`dist/` 或任何 DLL/EXE/截图（均已写入 `.gitignore`）。

## 许可证与免责声明

本项目遵循 [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE)。

本工具按“现状（AS IS）”提供，不附带任何明示或暗示担保。使用前请自行备份 `Userdata.db` 与原版主程序集；因误操作、系统重装或环境差异导致的数据丢失风险由使用者自行承担。
