import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { HealthSnapshot, ServerCredentials, ServerRecord, ServiceAction, ServiceInfo } from "../types/domain.js";
import type {
  CertificateInfo,
  ConnectorCapability,
  CreateFolderRequest,
  CreateSharedFolderRequest,
  DiskUsageEntry,
  FileOperationResult,
  FilePermissionInfo,
  FirewallRuleCreateRequest,
  FirewallRuleInfo,
  FirewallRuleSnapshot,
  FirewallRuleUpdateRequest,
  FolderUsage,
  IisApplicationInfo,
  IisAppPoolInfo,
  IisAppPoolStartModeState,
  IisAppPoolState,
  IisBindingState,
  IisInventory,
  IisResourceState,
  IisSiteInfo,
  IisSiteState,
  IisVirtualDirectoryInfo,
  ListeningPort,
  LocalGroupMemberState,
  LocalUserEnabledState,
  LogSearchQuery,
  LogSearchResult,
  LogSources,
  LogTail,
  LogTailQuery,
  NetworkConnectionInfo,
  NetworkInfo,
  NetworkProbeResult,
  PackageInfo,
  PackageUpdate,
  PortProcessInfo,
  ProcessInfo,
  ProcessQuery,
  RdpEnabledState,
  RebootStatus,
  RemoteDirectoryListing,
  RemoteFileSearchRequest,
  RemoteFileSearchResult,
  RemotePathRequest,
  RemoteTextFile,
  ScheduledTaskDefinition,
  ScheduledTaskInfo,
  ScheduledTaskSnapshot,
  ScheduledWindowsPowerState,
  ServerConnector,
  ServerDiagnosticsConnector,
  ServerFilesConnector,
  ServerInventoryConnector,
  WindowsBiosDetails,
  WindowsCertificateConnector,
  WindowsCertificateInfo,
  WindowsCertificatesInventory,
  WindowsCertificateState,
  WindowsDetails,
  WindowsFeaturesInventory,
  WindowsFirewallConnector,
  WindowsFirewallPolicy,
  WindowsFirewallProfileName,
  WindowsFirewallProfileState,
  WindowsHardwareDetails,
  WindowsHotfixesInventory,
  WindowsIdentityConnector,
  WindowsIisConnector,
  WindowsDiskQuotaEntry,
  WindowsDiskQuotasInventory,
  WindowsDisksInventory,
  WindowsLicenseInfo,
  WindowsLocalGroupInfo,
  WindowsLocalUserInfo,
  WindowsLocalUsersInventory,
  WindowsLocalUserState,
  WindowsNetworkProfileCategory,
  WindowsNetworkProfileInfo,
  WindowsNetworkProfileState,
  WindowsNetworkProfilesInventory,
  WindowsOsDetails,
  WindowsPhysicalDiskInfo,
  WindowsPowerAction,
  WindowsPowerConnector,
  WindowsRegistryConnector,
  WindowsRegistrySetting,
  WindowsRegistryValueState,
  WindowsProcessConnector,
  WindowsProcessState,
  WindowsScheduledTaskConnector,
  WindowsServiceConnector,
  WindowsUpdateCategoryKey,
  WindowsUpdateCompliance,
  WindowsUpdateComplianceUpdate,
  WindowsUpdateConnector,
  WindowsUpdateHistoryEntry,
  WindowsUpdateInstallResult,
  WindowsUpdateSeverity,
  WindowsUpdateStatus,
  WindowsUpdateStatusEntry,
  FirewallRuleState,
  ScheduledTaskState,
  SetPermissionsRequest,
  SharedFolderInfo,
  SystemAccounts,
  SystemInfo,
  TimeSyncStatus,
  WindowsServiceAction,
  WindowsServiceStartupType,
  WindowsServiceState,
  WindowsEventLogExport,
  WindowsEventLogLevel,
  WindowsSessionInfo,
  WindowsSessionsInventory,
  WindowsStorageConnector,
  WindowsStorageDiskInfo,
  WindowsVolumeCreationState,
  WindowsVolumeExtendState,
  WindowsVssInventory,
  WindowsVolumesInventory,
  WindowsRestorePointState,
  ApprovedPowerShellRequest,
  ApprovedPowerShellResult,
  WindowsApprovedPowerShellConnector,
  WindowsRestorePointConnector,
} from "../interfaces/server-connector.js";
import { getApprovedPowerShellScript } from "../approved-powershell.js";
import { validateNetworkProbe } from "../network-probe.js";
import { config } from "../config.js";
import { isProtectedWindowsLocalUser, isProtectedWindowsProcess, isProtectedWindowsProgram, isProtectedWindowsService, windowsLocalGroupSids } from "../operations/catalog.js";
import { isReservedWindowsTask } from "../operations/windows/reserved-tasks.js";
import {
  applyProcessQuery,
  normalizeDiskUsage,
  normalizeListeningPorts,
  normalizeLogQuery,
  normalizeLogTail,
  normalizeNetworkInfo,
  normalizePortProcess,
  normalizeProcesses,
  normalizeProcessQuery,
  normalizeSearchQuery,
  normalizeSystemAccounts,
  normalizeSystemInfo,
  validatePort,
} from "./diagnostic-parsers.js";
import {
  MAX_TEXT_BYTES,
  normalizeCertificates,
  normalizeConnections,
  normalizeDirectoryListing,
  normalizeFileSearch,
  normalizeFirewallRules,
  normalizeFolderUsage,
  normalizeLogSearch,
  normalizeLogSources,
  normalizePackages,
  normalizePendingUpdates,
  normalizeRebootStatus,
  normalizeScheduledTasks,
  normalizeTextFile,
  normalizeTimeSync,
  validateSearchPattern,
} from "./operations-parsers.js";

export type WinRmMode =
  | "connection" | "health" | "services" | "service-action"
  | "systemInfo" | "ports" | "processByPort" | "processes" | "diskUsage" | "tailLog" | "searchLogs" | "logSources" | "users" | "network" | "networkProbe"
  | "listDirectory" | "readTextFile" | "searchFiles" | "folderUsage" | "getPermissions" | "listShares" | "createFolder" | "writeTextFile" | "copyPath" | "movePath" | "deletePath" | "createSharedFolder" | "setPermissions"
  | "listCertificates" | "listPackages" | "pendingUpdates" | "listFirewallRules" | "listScheduledTasks" | "rebootRequired" | "timeSync" | "listConnections" | "windowsDetails"
  | "firewallRuleState" | "setFirewallRule" | "firewallRuleExists" | "firewallRuleSnapshot" | "createFirewallRule" | "updateFirewallRule" | "deleteFirewallRule" | "restoreFirewallRule"
  | "scheduledTaskState" | "setScheduledTask" | "scheduledTaskRunState" | "runScheduledTask"
  | "scheduledTaskSnapshot" | "registerScheduledTask" | "unregisterScheduledTask" | "restoreScheduledTask"
  | "windowsProcessState" | "terminateWindowsProcess"
  | "windowsUpdateStatus" | "installWindowsUpdates" | "windowsUpdateCompliance" | "installWindowsUpdatesByCategory"
  | "scheduledPowerAction" | "schedulePowerAction" | "cancelScheduledPowerAction"
  | "windowsRegistryValue" | "setWindowsRegistryValue"
  | "windowsFeatures" | "windowsVolumes" | "windowsHotfixes" | "windowsFirewallPolicy" | "windowsVss" | "windowsSessions"
  | "windowsFirewallProfiles" | "windowsFirewallProfileState" | "setWindowsFirewallProfileEnabled" | "setWindowsFirewallProfileDefaults" | "setWindowsFirewallProfileLogging"
  | "windowsNetworkProfiles" | "windowsNetworkProfileState" | "setWindowsNetworkProfileCategory"
  | "windowsDisks" | "windowsDiskQuotas" | "windowsVolumeExtendState" | "extendWindowsVolume"
  | "windowsCertificates" | "windowsCertificateState" | "importWindowsCertificate" | "removeWindowsCertificate"
  | "windowsServiceState" | "setWindowsServiceControl" | "setWindowsServiceStartupType"
  | "localGroupMemberState" | "setLocalGroupMember"
  | "localUserState" | "setLocalUserEnabled" | "rdpState" | "setRdpEnabled"
  | "windowsLocalUserState" | "createWindowsLocalUser" | "setWindowsLocalUserPassword" | "setWindowsLocalUserDescription" | "removeWindowsLocalUser" | "windowsLocalUsers"
  | "iisSiteState" | "setIisSiteState" | "iisAppPoolState" | "setIisAppPoolState" | "recycleIisAppPool" | "iisInventory"
  | "iisBindingState" | "addIisBinding" | "removeIisBinding" | "iisAppPoolStartMode" | "setIisAppPoolStartMode"
  | "exportEventLog"
  | "approvedPowerShell"
  | "windowsVolumeCreationState" | "createWindowsVolume"
  | "windowsRestorePointState" | "createWindowsRestorePoint";

export type PowerShellRunner = (server: ServerRecord, credentials: ServerCredentials, mode: WinRmMode, extra?: Record<string, unknown>) => Promise<unknown>;

const MAX_WINRM_OUTPUT_BYTES = 256 * 1024;

const powershell = String.raw`
$ErrorActionPreference = 'Stop'
$utf8NoBom = New-Object System.Text.UTF8Encoding -ArgumentList $false
try { [Console]::InputEncoding = $utf8NoBom } catch {}
try { [Console]::OutputEncoding = $utf8NoBom } catch {}
$OutputEncoding = $utf8NoBom
$p = ConvertFrom-Json -InputObject $env:INFRAOPS_WINRM_PAYLOAD
$sec = ConvertTo-SecureString -String $p.password -AsPlainText -Force
$cred = [System.Management.Automation.PSCredential]::new($p.username, $sec)
$requestJson = ConvertTo-Json -InputObject $p.request -Compress -Depth 6
$out = Invoke-Command -ComputerName $p.host -UseSSL -Port $p.port -Authentication Negotiate -Credential $cred -ArgumentList @($p.mode, $requestJson) -ScriptBlock {
  param($mode, $requestJson)
  $req = ConvertFrom-Json -InputObject $requestJson

  function Assert-InAllowedRoot($root, $path, $allowEqual) {
    $fullRoot = [System.IO.Path]::GetFullPath([string]$root).TrimEnd('\')
    $fullPath = [System.IO.Path]::GetFullPath([string]$path).TrimEnd('\')
    $within = $fullPath.Equals($fullRoot, [System.StringComparison]::OrdinalIgnoreCase) -or $fullPath.StartsWith($fullRoot + '\', [System.StringComparison]::OrdinalIgnoreCase)
    if (-not $within) { throw 'La ruta remota sale de la raíz permitida' }
    if (-not $allowEqual -and $fullPath.Equals($fullRoot, [System.StringComparison]::OrdinalIgnoreCase)) { throw 'La ruta remota no puede ser la raíz permitida' }
    return $fullPath
  }

  function Assert-SafeItem($item) {
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'La ruta remota es un enlace simbólico' }
  }

  function Get-LogEvents($logName, $since, $level, $lineCount) {
    $filter = @{ LogName = [string]$logName }
    if ($since) {
      $parsed = [datetime]::Parse([string]$since, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal)
      $filter['StartTime'] = $parsed.ToLocalTime()
    }
    if ($level) {
      $levelMap = @{ critical = 1; error = 2; warning = 3; info = 4; debug = 5 }
      $filter['Level'] = [int]$levelMap[[string]$level]
    }
    try {
      if ($filter.Count -gt 1) {
        return @(Get-WinEvent -FilterHashtable $filter -MaxEvents ([int]$lineCount) -ErrorAction Stop)
      }
      return @(Get-WinEvent -LogName ([string]$logName) -MaxEvents ([int]$lineCount) -ErrorAction Stop)
    } catch {
      if ([string]$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }
      throw
    }
  }

  function Format-EventLine($evt) {
    $message = if ($evt.Message) { ($evt.Message -replace '\r?\n', ' ') } else { '' }
    if ($message.Length -gt 500) { $message = $message.Substring(0, 500) }
    return ('{0:o} [{1}] {2} {3}: {4}' -f $evt.TimeCreated, $evt.LevelDisplayName, $evt.ProviderName, $evt.Id, $message)
  }

  function Format-DateTimeIso($value) {
    if ($null -eq $value) { return $null }
    try { return ([datetime]$value).ToUniversalTime().ToString('o') } catch { return [string]$value }
  }

  function Get-WindowsFirewallProfile($profile) {
    $name = switch ([string]$profile) {
      'domain' { 'Domain' }
      'private' { 'Private' }
      'public' { 'Public' }
      default { throw 'Perfil de firewall no válido' }
    }
    $item = @(Get-NetFirewallProfile -Name $name -ErrorAction Stop) | Select-Object -First 1
    if ($null -eq $item) { throw 'Perfil de firewall no encontrado' }
    return $item
  }

  function ConvertTo-WindowsFirewallProfileState($profile, $item) {
    [pscustomobject]@{
      profile = [string]$profile
      enabled = [bool]$item.Enabled
      defaultInboundAction = ([string]$item.DefaultInboundAction).ToLower()
      defaultOutboundAction = ([string]$item.DefaultOutboundAction).ToLower()
      logBlocked = [bool]$item.LogBlocked
      logAllowed = [bool]$item.LogAllowed
      logFileName = if ($item.LogFileName) { [string]$item.LogFileName } else { $null }
      logMaxSizeKilobytes = if ($null -ne $item.LogMaxSizeKilobytes) { [int]$item.LogMaxSizeKilobytes } else { $null }
    }
  }

  function ConvertTo-WindowsNetworkProfileState($profile) {
    $raw = ''
    try { $raw = [string]$profile.NetworkCategory } catch { $raw = '' }
    $category = switch ($raw) {
      'DomainAuthenticated' { 'domain' }
      'Private' { 'private' }
      'Public' { 'public' }
      default { 'unknown' }
    }
    [pscustomobject]@{
      interfaceIndex = [int]$profile.InterfaceIndex
      name = [string]$profile.Name
      interfaceAlias = [string]$profile.InterfaceAlias
      networkCategory = $category
      ipv4Connectivity = if ($profile.IPv4Connectivity) { [string]$profile.IPv4Connectivity } else { $null }
      ipv6Connectivity = if ($profile.IPv6Connectivity) { [string]$profile.IPv6Connectivity } else { $null }
    }
  }

  function Get-IisBindingStateObject($siteName, $protocol, $port, $hostHeader) {
    Import-Module WebAdministration -ErrorAction Stop
    $site = Get-Website -Name $siteName -ErrorAction Stop
    $normalizedHost = if ($null -eq $hostHeader) { '' } else { [string]$hostHeader }
    $found = $null
    foreach ($binding in @($site.Bindings.Collection)) {
      if ([string]$binding.protocol -ne $protocol) { continue }
      $match = [regex]::Match([string]$binding.bindingInformation, '^(.+):(\d+):(.*)$')
      if (-not $match.Success) { continue }
      if ([int]$match.Groups[2].Value -ne $port) { continue }
      if ($match.Groups[3].Value -ine $normalizedHost) { continue }
      $found = $binding
      break
    }
    if ($null -eq $found) {
      return [pscustomobject]@{
        siteName = $siteName
        protocol = $protocol
        port = [int]$port
        hostHeader = if ($normalizedHost) { $normalizedHost } else { $null }
        exists = $false
        certificateThumbprint = $null
      }
    }
    $certificateThumbprint = $null
    try {
      if ($found.certificateHash) { $certificateThumbprint = ([string]$found.certificateHash).ToUpper() }
    } catch {}
    [pscustomobject]@{
      siteName = $siteName
      protocol = $protocol
      port = [int]$port
      hostHeader = if ($normalizedHost) { $normalizedHost } else { $null }
      exists = $true
      certificateThumbprint = $certificateThumbprint
    }
  }

  function Get-AllowedRegistrySetting($setting) {
    $settings = @{
      'clear_pagefile_at_shutdown' = @{ path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'; name = 'ClearPageFileAtShutdown' }
      'limit_blank_password_use' = @{ path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'; name = 'LimitBlankPasswordUse' }
      'restrict_null_session_access' = @{ path = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; name = 'RestrictNullSessAccess' }
    }
    $entry = $settings[[string]$setting]
    if ($null -eq $entry) { throw 'Configuración de Registro no permitida' }
    return $entry
  }

  function Read-AllowedRegistrySetting($setting) {
    $entry = Get-AllowedRegistrySetting $setting
    $props = Get-ItemProperty -Path $entry.path -ErrorAction Stop
    $property = $props.PSObject.Properties[$entry.name]
    if ($null -eq $property) {
      return [pscustomobject]@{ setting = [string]$setting; exists = $false; value = $null }
    }
    $value = $property.Value
    try { $value = [int]$value } catch { throw 'El valor del Registro no es un entero válido' }
    if ($value -ne 0 -and $value -ne 1) { throw 'El valor del Registro permitido debe ser 0 o 1' }
    return [pscustomobject]@{ setting = [string]$setting; exists = $true; value = $value }
  }

  if ($mode -eq 'connection') {
    $true
  } elseif ($mode -eq 'health') {
    $os = Get-CimInstance Win32_OperatingSystem
    $cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
    $disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" | Select-Object -First 1
    $uptime = (Get-Date) - $os.LastBootUpTime
    [pscustomobject]@{
      hostname = $env:COMPUTERNAME
      os = $os.Caption
      uptime = ('{0}d {1}h {2}m' -f $uptime.Days, $uptime.Hours, $uptime.Minutes)
      cpuLoad = "$cpu%"
      memory = "$([math]::Round(($os.TotalVisibleMemorySize-$os.FreePhysicalMemory)/1MB,1))/$([math]::Round($os.TotalVisibleMemorySize/1MB,1)) GiB"
      disk = "$([math]::Round(($disk.Size-$disk.FreeSpace)/1GB,1))/$([math]::Round($disk.Size/1GB,1)) GiB ($([math]::Round(100*($disk.Size-$disk.FreeSpace)/$disk.Size))%)"
    }
  } elseif ($mode -eq 'services') {
    Get-CimInstance Win32_Service | Sort-Object Name | ForEach-Object {
      [pscustomobject]@{
        name = $_.Name
        state = [string]$_.State
        description = $_.DisplayName
        enabled = ($_.StartMode -ne 'Disabled')
        startupType = [string]$_.StartMode
        pid = [int]$_.ProcessId
        memoryMb = $null
      }
    }
  } elseif ($mode -eq 'service-action') {
    $serviceName = [string]$req.serviceName
    $action = [string]$req.action
    $service = Get-Service -Name $serviceName -ErrorAction Stop
    if ($action -eq 'start') { Start-Service -InputObject $service }
    elseif ($action -eq 'stop') { Stop-Service -InputObject $service -Force }
    elseif ($action -eq 'restart') { Restart-Service -InputObject $service -Force }
    "$action solicitado para $serviceName"
  } elseif ($mode -eq 'systemInfo') {
    $os = Get-CimInstance Win32_OperatingSystem
    $load = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
    $uptime = (Get-Date) - $os.LastBootUpTime
    [pscustomobject]@{
      hostname = $env:COMPUTERNAME
      os = $os.Caption
      kernel = $os.Version
      architecture = $os.OSArchitecture
      uptime = ('{0}d {1}h {2}m' -f $uptime.Days, $uptime.Hours, $uptime.Minutes)
      loadAverage = "$([math]::Round($load,1))%"
      cpuCount = [int]$env:NUMBER_OF_PROCESSORS
      memory = "$([math]::Round(($os.TotalVisibleMemorySize-$os.FreePhysicalMemory)/1MB,1))/$([math]::Round($os.TotalVisibleMemorySize/1MB,1)) GiB"
    }
  } elseif ($mode -eq 'ports') {
    @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort | Select-Object -First 200 | ForEach-Object {
      $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
      [pscustomobject]@{
        protocol = 'tcp'
        address = [string]$_.LocalAddress
        port = [int]$_.LocalPort
        process = $(if ($proc) { $proc.ProcessName } else { $null })
        pid = [int]$_.OwningProcess
      }
    })
  } elseif ($mode -eq 'processByPort') {
    $portNumber = [int]$req.port
    $connection = Get-NetTCPConnection -LocalPort $portNumber -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $connection) {
      $null
    } else {
      $processId = [int]$connection.OwningProcess
      $proc = Get-Process -Id $processId -ErrorAction SilentlyContinue
      $cim = Get-CimInstance Win32_Process -Filter "ProcessId=$processId" -ErrorAction SilentlyContinue
      $owner = $null
      if ($null -ne $cim) {
        try { $owner = ($cim | Invoke-CimMethod -MethodName GetOwner -ErrorAction Stop).User } catch { $owner = $null }
      }
      [pscustomobject]@{
        port = $portNumber
        protocol = 'tcp'
        address = [string]$connection.LocalAddress
        process = $(if ($proc) { $proc.ProcessName } elseif ($cim) { $cim.Name } else { $null })
        pid = $processId
        user = $owner
        command = $(if ($cim) { $cim.CommandLine } else { $null })
        workingDirectory = $null
      }
    }
  } elseif ($mode -eq 'processes') {
    $sortBy = [string]$req.sortBy
    if ($sortBy -eq 'cpu') {
      $logicalProcessors = 1
      try {
        $computerSystem = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($computerSystem -and $computerSystem.NumberOfLogicalProcessors) { $logicalProcessors = [int]$computerSystem.NumberOfLogicalProcessors }
      } catch {}
      if ($logicalProcessors -lt 1) { $logicalProcessors = 1 }
      $beforeCpu = @{}
      foreach ($proc in @(Get-Process -ErrorAction SilentlyContinue)) {
        try { if ($null -ne $proc.CPU) { $beforeCpu[[int]$proc.Id] = [double]$proc.CPU } } catch {}
      }
      Start-Sleep -Milliseconds 400
      @(Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
        $cpuPercent = 0.0
        try {
          if ($null -ne $_.CPU -and $beforeCpu.ContainsKey([int]$_.Id)) {
            $deltaCpu = [double]$_.CPU - [double]$beforeCpu[[int]$_.Id]
            if ($deltaCpu -gt 0) { $cpuPercent = [math]::Round(($deltaCpu / (0.4 * $logicalProcessors)) * 100, 1) }
          }
        } catch {}
        [pscustomobject]@{
          user = $null
          pid = [int]$_.Id
          cpuPercent = $cpuPercent
          memoryPercent = $null
          memoryMb = [math]::Round([double]$_.WorkingSet64 / 1MB, 1)
          name = [string]$_.ProcessName
          command = $null
        }
      } | Sort-Object -Property cpuPercent -Descending | Select-Object -First 200)
    } else {
      $perf = @(Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne '_Total' -and $_.Name -ne 'Idle' })
      if ($perf.Count -gt 0) {
        @($perf | Sort-Object -Property WorkingSetPrivate -Descending | Select-Object -First 200 | ForEach-Object {
          [pscustomobject]@{
            user = $null
            pid = [int]$_.IDProcess
            cpuPercent = [double]$_.PercentProcessorTime
            memoryPercent = $null
            memoryMb = [math]::Round([double]$_.WorkingSetPrivate / 1MB, 1)
            name = [string]$_.Name
            command = $null
          }
        })
      } else {
        @(Get-Process -ErrorAction SilentlyContinue | Sort-Object -Property WorkingSet64 -Descending | Select-Object -First 200 | ForEach-Object {
          [pscustomobject]@{
            user = $null
            pid = [int]$_.Id
            cpuPercent = $null
            memoryPercent = $null
            memoryMb = [math]::Round([double]$_.WorkingSet64 / 1MB, 1)
            name = [string]$_.ProcessName
            command = $null
          }
        })
      }
    }
  } elseif ($mode -eq 'diskUsage') {
    @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue | ForEach-Object {
      $size = [double]$_.Size
      $free = [double]$_.FreeSpace
      $used = $size - $free
      $invariant = [System.Globalization.CultureInfo]::InvariantCulture
      $usePercent = if ($size -gt 0) { [string]::Format($invariant, '{0}%', [math]::Round(100 * $used / $size)) } else { '0%' }
      [pscustomobject]@{
        filesystem = [string]$_.DeviceID
        mountPoint = ([string]$_.DeviceID) + '\'
        size = [string]::Format($invariant, '{0:N1} GiB', $size / 1GB)
        used = [string]::Format($invariant, '{0:N1} GiB', $used / 1GB)
        available = [string]::Format($invariant, '{0:N1} GiB', $free / 1GB)
        usePercent = $usePercent
      }
    })
  } elseif ($mode -eq 'tailLog') {
    $logName = [string]$req.logName
    $events = @(Get-LogEvents $logName ([string]$req.since) ([string]$req.level) ([int]$req.lines))
    $lines = @($events | Sort-Object TimeCreated | ForEach-Object { Format-EventLine $_ })
    [pscustomobject]@{
      source = "eventlog:$logName"
      lines = $lines
    }
  } elseif ($mode -eq 'searchLogs') {
    $logName = [string]$req.logName
    $pattern = [string]$req.pattern
    $maxMatches = [int]$req.maxMatches
    $lines = @(Get-LogEvents $logName ([string]$req.since) ([string]$req.level) ([int]$req.lines))
    $found = @()
    $lineNumber = 0
    foreach ($evt in @($lines | Sort-Object TimeCreated)) {
      $lineNumber += 1
      $message = if ($evt.Message) { ($evt.Message -replace '\r?\n', ' ') } else { '' }
      if ($message.IndexOf($pattern, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        if ($found.Count -ge $maxMatches) { break }
        $entry = Format-EventLine $evt
        $found += [pscustomobject]@{ line = $lineNumber; text = $entry }
      }
    }
    [pscustomobject]@{
      source = "eventlog:$logName"
      pattern = $pattern
      matches = @($found)
      truncated = ($found.Count -ge $maxMatches)
    }
  } elseif ($mode -eq 'logSources') {
    [pscustomobject]@{
      files = @()
      units = @()
      eventLogs = @('Application', 'System', 'Security')
    }
  } elseif ($mode -eq 'users') {
    [pscustomobject]@{
      users = @(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -First 200 | ForEach-Object {
        [pscustomobject]@{
          username = [string]$_.Name
          uid = $null
          home = $null
          shell = $null
          enabled = (-not [bool]$_.Disabled)
          description = $(if ($_.Description) { [string]$_.Description } else { $null })
        }
      })
      groups = @(Get-CimInstance Win32_Group -Filter "LocalAccount=True" -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -First 200 | ForEach-Object {
        [pscustomobject]@{
          name = [string]$_.Name
          gid = $null
        }
      })
    }
  } elseif ($mode -eq 'networkProbe') {
    $probeMode = [string]$req.mode
    $target = [string]$req.target
    if ($probeMode -eq 'ping') {
      $ok = $false
      $ping = New-Object System.Net.NetworkInformation.Ping
      for ($i = 0; $i -lt 3 -and -not $ok; $i++) {
        try { if ($ping.Send($target, 2000).Status -eq 'Success') { $ok = $true } } catch {}
      }
      [pscustomobject]@{ mode = 'ping'; target = $target; success = [bool]$ok; addresses = @(); summary = $(if ($ok) { 'Responde a ping' } else { 'Sin respuesta a ping' }) }
    } elseif ($probeMode -eq 'dns') {
      try { $addresses = @([System.Net.Dns]::GetHostAddresses($target) | ForEach-Object { $_.IPAddressToString } | Select-Object -Unique) } catch { $addresses = @() }
      $ok = $addresses.Count -gt 0
      [pscustomobject]@{ mode = 'dns'; target = $target; success = [bool]$ok; addresses = @($addresses); summary = $(if ($ok) { 'Resolución DNS correcta' } else { 'Sin registros DNS' }) }
    } elseif ($probeMode -eq 'tcp') {
      $port = [int]$req.port
      $ok = $false
      $client = New-Object System.Net.Sockets.TcpClient
      try {
        $task = $client.ConnectAsync($target, $port)
        if ($task.Wait(3000) -and $client.Connected) { $ok = $true }
      } catch {} finally { $client.Close() }
      [pscustomobject]@{ mode = 'tcp'; target = $target; success = [bool]$ok; addresses = @(); hops = @(); summary = $(if ($ok) { "Puerto $port accesible" } else { "Puerto $port no accesible" }) }
    } elseif ($probeMode -eq 'traceroute') {
      $hops = @()
      $ok = $false
      try {
        $output = @(& "$env:SystemRoot\System32\tracert.exe" -d -h 15 -w 1000 $target 2>&1)
        $exitCode = $LASTEXITCODE
        foreach ($line in $output) {
          $text = ([string]$line).Trim()
          if ($text -match '^\d+\s+') { $hops += $text.Substring(0, [Math]::Min(200, $text.Length)) }
        }
        $hops = @($hops | Select-Object -First 20)
        $ok = ($exitCode -eq 0) -and ($hops.Count -gt 0)
      } catch { $ok = $false }
      [pscustomobject]@{ mode = 'traceroute'; target = $target; success = [bool]$ok; addresses = @(); hops = @($hops); summary = $(if ($ok) { "Trayecto con $($hops.Count) saltos" } else { 'Sin trayecto de red' }) }
    } else { throw 'Modo de diagnóstico de red no válido' }
  } elseif ($mode -eq 'exportEventLog') {
    $logName = [string]$req.logName
    if (@('Application', 'System', 'Security') -notcontains $logName) { throw 'Registro de eventos no permitido' }
    $level = if ($req.level) { [string]$req.level } else { $null }
    $since = if ($req.since) { [string]$req.since } else { $null }
    $maxEvents = [int]$req.maxEvents
    $format = if ($req.format) { [string]$req.format } else { 'jsonl' }
    if ($maxEvents -lt 1 -or $maxEvents -gt 100) { throw 'El máximo de eventos debe estar entre 1 y 100' }
    if ($format -ne 'jsonl' -and $format -ne 'csv') { throw 'Formato de exportación no válido' }
    $events = @(Get-LogEvents $logName $since $level ($maxEvents + 1))
    $truncated = $events.Count -gt $maxEvents
    $selected = @($events | Select-Object -First $maxEvents)
    if ($format -eq 'csv') {
      $lines = @('time,level,provider,id,message')
      foreach ($evt in $selected) {
        $message = if ($evt.Message) { ($evt.Message -replace '\r?\n', ' ') } else { '' }
        if ($message.Length -gt 500) { $message = $message.Substring(0, 500) }
        $values = @($evt.TimeCreated.ToUniversalTime().ToString('o'), [string]$evt.LevelDisplayName, [string]$evt.ProviderName, [string]$evt.Id, $message)
        $escaped = @($values | ForEach-Object { '"' + ((([string]$_) -replace '"', '""')) + '"' })
        $lines += ($escaped -join ',')
      }
      $content = ($lines -join ([char]10))
    } else {
      $lines = @()
      foreach ($evt in $selected) {
        $message = if ($evt.Message) { ($evt.Message -replace '\r?\n', ' ') } else { '' }
        if ($message.Length -gt 500) { $message = $message.Substring(0, 500) }
        $row = [pscustomobject]@{ time = $evt.TimeCreated.ToUniversalTime().ToString('o'); level = [string]$evt.LevelDisplayName; provider = [string]$evt.ProviderName; id = [int]$evt.Id; message = $message }
        $lines += ($row | ConvertTo-Json -Compress -Depth 3)
      }
      $content = ($lines -join ([char]10))
    }
    [pscustomobject]@{ supported = $true; source = ('eventlog:' + $logName); format = $format; lineCount = $selected.Count; truncated = [bool]$truncated; content = $content }
  } elseif ($mode -eq 'network') {
    [pscustomobject]@{
      interfaces = @(Get-NetIPAddress -ErrorAction SilentlyContinue | Sort-Object InterfaceIndex, IPAddress | Select-Object -First 200 | ForEach-Object {
        $family = if ($_.AddressFamily.ToString() -eq 'IPv6') { 'ipv6' } else { 'ipv4' }
        [pscustomobject]@{
          name = [string]$_.InterfaceAlias
          family = $family
          address = ('{0}/{1}' -f $_.IPAddress, $_.PrefixLength)
        }
      })
      routes = @(Get-NetRoute -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 100 | ForEach-Object {
        ('{0} via {1} dev {2} metric {3}' -f $_.DestinationPrefix, $_.NextHop, $_.InterfaceAlias, $_.RouteMetric)
      })
      dnsServers = @(Get-DnsClientServerAddress -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses } | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique)
    }
  } elseif ($mode -eq 'listDirectory') {
    $fullPath = Assert-InAllowedRoot $req.root $req.path $true
    $item = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
    Assert-SafeItem $item
    if (-not $item.PSIsContainer) { throw 'La ruta remota no es un directorio' }
    $limit = [int]$req.limit
    $entries = @(Get-ChildItem -LiteralPath $fullPath -Force -ErrorAction Stop | Select-Object -First ($limit + 1) | ForEach-Object {
      $isLink = (($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
      $type = if ($isLink) { 'symlink' } elseif ($_.PSIsContainer) { 'directory' } else { 'file' }
      [pscustomobject]@{
        name = $_.Name
        type = $type
        size = if ($_.PSIsContainer) { $null } else { [long]$_.Length }
        modifiedAt = $_.LastWriteTimeUtc.ToString('o')
      }
    })
    [pscustomobject]@{
      path = $fullPath
      entries = @($entries | Select-Object -First $limit)
      truncated = ($entries.Count -gt $limit)
    }
  } elseif ($mode -eq 'readTextFile') {
    $fullPath = Assert-InAllowedRoot $req.root $req.path $false
    $item = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
    Assert-SafeItem $item
    if ($item.PSIsContainer) { throw 'La ruta remota no es un archivo regular' }
    $maxBytes = [int]$req.maxBytes
    if ($maxBytes -le 0 -or $maxBytes -gt ${MAX_TEXT_BYTES}) { throw 'El límite de lectura no es válido' }
    $length = [int][Math]::Min([long]$item.Length, [long]$maxBytes)
    $buffer = New-Object byte[] $length
    $read = 0
    if ($length -gt 0) {
      $stream = [System.IO.FileStream]::new($fullPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
      try { $read = $stream.Read($buffer, 0, $length) } finally { $stream.Dispose() }
    }
    if ($read -eq 0) {
      $content = ''
    } elseif ($read -ge 3 -and $buffer[0] -eq 0xEF -and $buffer[1] -eq 0xBB -and $buffer[2] -eq 0xBF) {
      $content = [System.Text.Encoding]::UTF8.GetString($buffer, 3, $read - 3)
    } elseif ($read -ge 2 -and $buffer[0] -eq 0xFF -and $buffer[1] -eq 0xFE) {
      $content = [System.Text.Encoding]::Unicode.GetString($buffer, 2, $read - 2)
    } elseif ($read -ge 2 -and $buffer[0] -eq 0xFE -and $buffer[1] -eq 0xFF) {
      $content = [System.Text.Encoding]::BigEndianUnicode.GetString($buffer, 2, $read - 2)
    } else {
      try {
        $utf8 = New-Object System.Text.UTF8Encoding -ArgumentList $false, $true
        $content = $utf8.GetString($buffer, 0, $read)
      } catch {
        $content = [System.Text.Encoding]::Default.GetString($buffer, 0, $read)
      }
    }
    [pscustomobject]@{
      path = $fullPath
      size = [long]$item.Length
      content = $content
      truncated = ([long]$item.Length -gt [long]$maxBytes)
    }
  } elseif ($mode -eq 'searchFiles') {
    $searchRoot = Assert-InAllowedRoot $req.root $req.path $true
    $rootItem = Get-Item -LiteralPath $searchRoot -Force -ErrorAction Stop
    Assert-SafeItem $rootItem
    if (-not $rootItem.PSIsContainer) { throw 'La ruta remota no es un directorio' }
    $entries = @(Get-ChildItem -LiteralPath $searchRoot -Recurse -Depth 3 -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName.StartsWith($searchRoot + '\', [System.StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1000 | ForEach-Object {
      $isLink = (($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
      $type = if ($isLink) { 'symlink' } elseif ($_.PSIsContainer) { 'directory' } else { 'file' }
      [pscustomobject]@{
        path = $_.FullName
        name = $_.Name
        type = $type
        size = if ($_.PSIsContainer) { $null } else { [long]$_.Length }
        modifiedAt = $_.LastWriteTimeUtc.ToString('o')
      }
    })
    [pscustomobject]@{ root = $searchRoot; entries = $entries }
  } elseif ($mode -eq 'folderUsage') {
    $fullPath = Assert-InAllowedRoot $req.root $req.path $true
    $item = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
    Assert-SafeItem $item
    $sum = 0
    if ($item.PSIsContainer) {
      $measured = Get-ChildItem -LiteralPath $fullPath -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum
      if ($measured -and $null -ne $measured.Sum) { $sum = [long]$measured.Sum }
    } else {
      $sum = [long]$item.Length
    }
    [pscustomobject]@{ path = $fullPath; bytes = $sum; humanSize = $null }
  } elseif ($mode -eq 'getPermissions') {
    $fullPath = Assert-InAllowedRoot $req.root $req.path $true
    $item = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
    Assert-SafeItem $item
    $acl = Get-Acl -LiteralPath $fullPath
    $aclLines = @($acl.Access | Select-Object -First 50 | ForEach-Object {
      '{0}|{1}|{2}|{3}' -f $_.IdentityReference, $_.AccessControlType, $_.FileSystemRights, $_.IsInherited
    })
    [pscustomobject]@{
      path = $fullPath
      owner = $(if ($acl.Owner) { [string]$acl.Owner } else { $null })
      group = $(if ($acl.Group) { [string]$acl.Group } else { $null })
      mode = $null
      acl = $aclLines
    }
  } elseif ($mode -eq 'listShares') {
    @(Get-SmbShare -ErrorAction SilentlyContinue | Select-Object -First 100 | ForEach-Object {
      $shareName = $_.Name
      $permissions = @(Get-SmbShareAccess -Name $shareName -ErrorAction SilentlyContinue | ForEach-Object {
        ('{0}:{1}' -f $_.AccountName, $_.AccessControlType)
      })
      [pscustomobject]@{
        name = [string]$shareName
        path = $(if ($_.Path) { [string]$_.Path } else { $null })
        description = $(if ($_.Description) { [string]$_.Description } else { $null })
        permissions = $permissions
      }
    })
  } elseif ($mode -eq 'createFolder') {
    $fullRoot = Assert-InAllowedRoot $req.root $req.root $true
    $fullPath = Assert-InAllowedRoot $req.root $req.path $false
    if (-not (Test-Path -LiteralPath $fullRoot -PathType Container)) { throw 'La raíz permitida no existe' }
    if (Test-Path -LiteralPath $fullPath) {
      $existing = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
      Assert-SafeItem $existing
      if (-not $existing.PSIsContainer) { throw 'La ruta remota ya existe y no es una carpeta' }
    } else {
      New-Item -ItemType Directory -Path $fullPath -Force -ErrorAction Stop | Out-Null
    }
    [pscustomobject]@{ path = $fullPath; summary = 'Carpeta creada' }
  } elseif ($mode -eq 'writeTextFile') {
    $fullPath = Assert-InAllowedRoot $req.root $req.path $false
    $parent = Split-Path -Parent $fullPath
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'La carpeta destino no existe' }
    if (Test-Path -LiteralPath $fullPath) {
      $existing = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
      Assert-SafeItem $existing
      if ($existing.PSIsContainer) { throw 'La ruta remota es una carpeta' }
      if (-not [bool]$req.overwrite) { throw 'El archivo ya existe' }
    }
    [System.IO.File]::WriteAllText($fullPath, [string]$req.content, (New-Object System.Text.UTF8Encoding($false)))
    [pscustomobject]@{ path = $fullPath; summary = 'Archivo de texto escrito' }
  } elseif ($mode -eq 'copyPath' -or $mode -eq 'movePath') {
    $source = Assert-InAllowedRoot $req.root $req.path $false
    $destination = Assert-InAllowedRoot $req.root $req.destination $false
    if ($source -ieq $destination) { throw 'El origen y el destino no pueden ser iguales' }
    if (-not (Test-Path -LiteralPath $source)) { throw 'La ruta de origen no existe' }
    $sourceItem = Get-Item -LiteralPath $source -Force -ErrorAction Stop
    Assert-SafeItem $sourceItem
    $destinationParent = Split-Path -Parent $destination
    if (-not (Test-Path -LiteralPath $destinationParent -PathType Container)) { throw 'La carpeta destino no existe' }
    if (Test-Path -LiteralPath $destination) {
      $destinationItem = Get-Item -LiteralPath $destination -Force -ErrorAction Stop
      Assert-SafeItem $destinationItem
      if (-not [bool]$req.overwrite) { throw 'El destino ya existe' }
    }
    if ($mode -eq 'copyPath') {
      Copy-Item -LiteralPath $source -Destination $destination -Recurse -Force -ErrorAction Stop
      [pscustomobject]@{ path = $destination; summary = 'Ruta copiada' }
    } else {
      Move-Item -LiteralPath $source -Destination $destination -Force -ErrorAction Stop
      [pscustomobject]@{ path = $destination; summary = 'Ruta movida' }
    }
  } elseif ($mode -eq 'deletePath') {
    $fullPath = Assert-InAllowedRoot $req.root $req.path $false
    if (-not (Test-Path -LiteralPath $fullPath)) { throw 'La ruta remota no existe' }
    $item = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
    Assert-SafeItem $item
    if ($item.PSIsContainer -and -not [bool]$req.recursive) {
      $children = @(Get-ChildItem -LiteralPath $fullPath -Force -ErrorAction Stop)
      if ($children.Count -gt 0) { throw 'La carpeta no está vacía; indica recursive' }
    }
    Remove-Item -LiteralPath $fullPath -Recurse:$([bool]$req.recursive) -Force -ErrorAction Stop
    [pscustomobject]@{ path = $fullPath; summary = 'Ruta eliminada' }
  } elseif ($mode -eq 'createSharedFolder') {
    $fullRoot = Assert-InAllowedRoot $req.root $req.root $true
    $fullPath = Assert-InAllowedRoot $req.root $req.path $false
    if (-not (Test-Path -LiteralPath $fullRoot -PathType Container)) { throw 'La raíz permitida no existe' }
    $shareName = [string]$req.shareName
    $principal = [string]$req.principal
    $access = [string]$req.access
    if ($shareName -notmatch '^[A-Za-z0-9._-]{1,80}$') { throw 'El nombre del recurso compartido no es válido' }
    if ($principal -notmatch '^[A-Za-z0-9 ._\\@-]{1,128}$') { throw 'El principal no es válido' }
    if (-not (Test-Path -LiteralPath $fullPath -PathType Container)) {
      New-Item -ItemType Directory -Path $fullPath -Force -ErrorAction Stop | Out-Null
    }
    if ($access -eq 'read') {
      New-SmbShare -Name $shareName -Path $fullPath -ReadAccess $principal -ErrorAction Stop | Out-Null
      $rights = 'RX'
    } elseif ($access -eq 'modify') {
      New-SmbShare -Name $shareName -Path $fullPath -ChangeAccess $principal -ErrorAction Stop | Out-Null
      $rights = 'M'
    } else {
      New-SmbShare -Name $shareName -Path $fullPath -FullAccess $principal -ErrorAction Stop | Out-Null
      $rights = 'F'
    }
    & icacls $fullPath /grant ($principal + ':(OI)(CI)' + $rights) /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'No se pudieron aplicar los permisos NTFS' }
    [pscustomobject]@{ path = $fullPath; summary = "Carpeta compartida $shareName creada" }
  } elseif ($mode -eq 'setPermissions') {
    $fullPath = Assert-InAllowedRoot $req.root $req.path $true
    if (-not (Test-Path -LiteralPath $fullPath)) { throw 'La ruta remota no existe' }
    $recursive = [bool]$req.recursive
    $owner = [string]$req.owner
    if ($owner) {
      if ($owner -notmatch '^[A-Za-z0-9 ._\\@-]{1,128}$') { throw 'El propietario no es válido' }
      $ownerArgs = @($fullPath, '/setowner', $owner, '/Q')
      if ($recursive) { $ownerArgs += '/T' }
      & icacls @ownerArgs | Out-Null
      if ($LASTEXITCODE -ne 0) { throw 'No se pudo cambiar el propietario' }
    }
    foreach ($entry in @($req.acl)) {
      $principal = [string]$entry.principal
      if ($principal -notmatch '^[A-Za-z0-9 ._\\@-]{1,128}$') { throw 'El principal no es válido' }
      $rights = switch ([string]$entry.rights) { 'read' { 'RX' } 'modify' { 'M' } default { 'F' } }
      $spec = $principal + ':(OI)(CI)' + $rights
      $icaclsArgs = @($fullPath)
      if ([string]$entry.access -eq 'deny') { $icaclsArgs += '/deny' } else { $icaclsArgs += '/grant' }
      $icaclsArgs += @($spec, '/Q')
      if ($recursive) { $icaclsArgs += '/T' }
      & icacls @icaclsArgs | Out-Null
      if ($LASTEXITCODE -ne 0) { throw 'No se pudieron aplicar los permisos' }
    }
    [pscustomobject]@{ path = $fullPath; summary = 'Permisos actualizados' }
  } elseif ($mode -eq 'listCertificates') {
    $certificates = @()
    foreach ($store in @('Cert:\LocalMachine\My', 'Cert:\LocalMachine\Root')) {
      $certificates += @(Get-ChildItem -Path $store -ErrorAction SilentlyContinue | Select-Object -First 100 | ForEach-Object {
        [pscustomobject]@{
          subject = [string]$_.Subject
          issuer = [string]$_.Issuer
          validFrom = $_.NotBefore.ToUniversalTime().ToString('o')
          validTo = $_.NotAfter.ToUniversalTime().ToString('o')
          daysRemaining = [int][math]::Floor(($_.NotAfter - (Get-Date)).TotalDays)
          source = $store
          serialNumber = [string]$_.SerialNumber
          thumbprint = [string]$_.Thumbprint
        }
      })
    }
    @($certificates | Select-Object -First 200)
  } elseif ($mode -eq 'windowsDetails') {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    $bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
    $cpus = @(Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | ForEach-Object { ([string]$_.Name).Trim() } | Where-Object { $_ } | Select-Object -Unique)
    $osInfo = [pscustomobject]@{
      caption = [string]$os.Caption
      version = [string]$os.Version
      build = [string]$os.BuildNumber
      architecture = [string]$os.OSArchitecture
      installedAt = $(if ($os.InstallDate) { $os.InstallDate.ToUniversalTime().ToString('o') } else { $null })
      lastBootAt = $(if ($os.LastBootUpTime) { $os.LastBootUpTime.ToUniversalTime().ToString('o') } else { $null })
    }
    $hardwareInfo = if ($cs) {
      [pscustomobject]@{
        manufacturer = [string]$cs.Manufacturer
        model = [string]$cs.Model
        totalMemoryBytes = $(if ($cs.TotalPhysicalMemory) { [int64]$cs.TotalPhysicalMemory } else { $null })
        processorNames = @($cpus)
      }
    } else { $null }
    $biosInfo = if ($bios) {
      [pscustomobject]@{
        manufacturer = [string]$bios.Manufacturer
        version = [string]$bios.SMBIOSBIOSVersion
        releaseDate = $(if ($bios.ReleaseDate) { $bios.ReleaseDate.ToUniversalTime().ToString('o') } else { $null })
      }
    } else { $null }
    $disks = @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue | Select-Object -First 50 | ForEach-Object {
      [pscustomobject]@{
        index = [int]$_.Index
        friendlyName = [string]$_.Model
        mediaType = $(if ($_.MediaType) { [string]$_.MediaType } else { $null })
        sizeBytes = $(if ($_.Size) { [int64]$_.Size } else { $null })
        healthStatus = $(if ($_.Status) { [string]$_.Status } else { $null })
      }
    })
    $licensing = @()
    try {
      $licensing = @(Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL AND ApplicationId='55c92734-d682-4d71-983e-d6ec3f16059f'" -ErrorAction Stop | Select-Object -First 20 | ForEach-Object {
        [pscustomobject]@{ name = [string]$_.Name; description = [string]$_.Description; licenseStatus = [string]$_.LicenseStatus }
      })
    } catch {}
    [pscustomobject]@{ supported = $true; os = $osInfo; hardware = $hardwareInfo; bios = $biosInfo; licensing = @($licensing); physicalDisks = @($disks) }
  } elseif ($mode -eq 'listPackages') {
    $keys = @(
      'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
      'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    @(Get-ItemProperty -Path $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object -First 500 | ForEach-Object {
      [pscustomobject]@{ name = [string]$_.DisplayName; version = $(if ($_.DisplayVersion) { [string]$_.DisplayVersion } else { '' }) }
    })
  } elseif ($mode -eq 'pendingUpdates') {
    try {
      $session = New-Object -ComObject Microsoft.Update.Session
      $searcher = $session.CreateUpdateSearcher()
      $result = $searcher.Search("IsInstalled=0 and IsHidden=0")
      @($result.Updates | Select-Object -First 100 | ForEach-Object {
        $kb = $(if ($_.KBArticleIDs -and $_.KBArticleIDs.Count -gt 0) { 'KB' + [string]$_.KBArticleIDs[0] } else { $null })
        [pscustomobject]@{ name = [string]$_.Title; currentVersion = $null; availableVersion = $kb }
      })
    } catch {
      @()
    }
  } elseif ($mode -eq 'listFirewallRules') {
    @(Get-NetFirewallRule -Enabled True -ErrorAction SilentlyContinue | Select-Object -First 200 | ForEach-Object {
      [pscustomobject]@{
        name = [string]$_.DisplayName
        action = [string]$_.Action
        details = ('{0} | {1} | {2}' -f $_.Name, $_.Direction, $_.Profile)
      }
    })
  } elseif ($mode -eq 'listScheduledTasks') {
    @(Get-ScheduledTask -ErrorAction SilentlyContinue | Select-Object -First 100 | ForEach-Object {
      $taskInfo = $null
      try { $taskInfo = Get-ScheduledTaskInfo -TaskName $_.TaskName -TaskPath $_.TaskPath -ErrorAction SilentlyContinue } catch { $taskInfo = $null }
      [pscustomobject]@{
        name = ([string]$_.TaskPath + [string]$_.TaskName)
        schedule = [string]$_.State
        nextRun = $(if ($taskInfo -and $taskInfo.NextRunTime) { $taskInfo.NextRunTime.ToUniversalTime().ToString('o') } else { $null })
        state = [string]$_.State
        source = 'TaskScheduler'
      }
    })
  } elseif ($mode -eq 'rebootRequired') {
    $reasons = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reasons += 'Component Based Servicing' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $reasons += 'Windows Update' }
    $rename = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
    if ($null -ne $rename) { $reasons += 'Pending file renames' }
    [pscustomobject]@{ required = ($reasons.Count -gt 0); reasons = $reasons }
  } elseif ($mode -eq 'timeSync') {
    $status = @()
    $stdoutText = ''
    try {
      $oemCodePage = 437
      try {
        $oemCodePage = [System.Globalization.CultureInfo]::InstalledUICulture.TextInfo.OEMCodePage
        if (-not $oemCodePage) { $oemCodePage = [System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage }
      } catch {}
      $oemEncoding = $null
      try { $oemEncoding = [System.Text.Encoding]::GetEncoding([int]$oemCodePage) } catch { $oemEncoding = [System.Text.Encoding]::Default }
      $startInfo = New-Object System.Diagnostics.ProcessStartInfo
      $startInfo.FileName = (Join-Path $env:SystemRoot 'System32\w32tm.exe')
      $startInfo.Arguments = '/query /status'
      $startInfo.UseShellExecute = $false
      $startInfo.RedirectStandardOutput = $true
      $startInfo.RedirectStandardError = $true
      $startInfo.CreateNoWindow = $true
      $startInfo.StandardOutputEncoding = $oemEncoding
      $startInfo.StandardErrorEncoding = $oemEncoding
      $w32Process = [System.Diagnostics.Process]::Start($startInfo)
      $stdoutText = $w32Process.StandardOutput.ReadToEnd()
      $stderrText = $w32Process.StandardError.ReadToEnd()
      $w32Process.WaitForExit()
      if ($stdoutText) { $status = @($stdoutText -split '\r?\n' | Where-Object { $_.Trim() -ne '' }) }
    } catch {
      $status = @()
    }
    $configured = $false
    $synchronized = $null
    try {
      $w32Params = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' -ErrorAction SilentlyContinue
      $timeType = if ($w32Params -and $null -ne $w32Params.Type) { [string]$w32Params.Type } else { '' }
      $w32Service = Get-Service -Name W32Time -ErrorAction SilentlyContinue
      if ($null -ne $w32Service) {
        $configured = ($timeType -ne 'NoSync')
        if ($configured -and $status.Count -gt 0) {
          $synchronized = -not ($stdoutText -match 'LOCL|Local CMOS Clock|CMOS local|Free-running|Free running')
        }
      }
    } catch {}
    [pscustomobject]@{
      synchronized = $synchronized
      configured = $configured
      timezone = [string](Get-TimeZone).Id
      detail = $(if ($status.Count -gt 0) { (($status | Select-Object -First 5) -join ' | ') } else { $null })
    }
  } elseif ($mode -eq 'approvedPowerShell') {
  $scriptBody = [string]$req.script
  $scriptParams = $req.params
  if ($null -eq $scriptParams) { $scriptParams = [pscustomobject]@{} }
  $result = & ([scriptblock]::Create($scriptBody)) $scriptParams
  [pscustomobject]@{ scriptId = [string]$req.scriptId; result = $result }
  } elseif ($mode -eq 'listConnections') {
    @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Select-Object -First 200 | ForEach-Object {
      $proc = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
      [pscustomobject]@{
        protocol = 'tcp'
        localAddress = [string]$_.LocalAddress
        localPort = [int]$_.LocalPort
        remoteAddress = $(if ($_.RemoteAddress) { [string]$_.RemoteAddress } else { $null })
        remotePort = $(if ($_.RemotePort) { [int]$_.RemotePort } else { $null })
        state = [string]$_.State
        process = $(if ($proc) { $proc.ProcessName } else { $null })
        pid = [int]$_.OwningProcess
      }
    })
  } elseif ($mode -eq 'windowsServiceState') {
    $serviceName = [string]$req.serviceName
    $service = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop | Select-Object -First 1
    if ($null -eq $service) { throw 'Servicio de Windows no encontrado' }
    [pscustomobject]@{ serviceName = [string]$service.Name; status = [string]$service.State; startMode = [string]$service.StartMode }
  } elseif ($mode -eq 'setWindowsServiceControl') {
    $serviceName = [string]$req.serviceName
    $action = [string]$req.action
    $service = Get-Service -Name $serviceName -ErrorAction Stop
    if ($action -eq 'start') { Start-Service -InputObject $service }
    elseif ($action -eq 'stop') { Stop-Service -InputObject $service -Force }
    elseif ($action -eq 'restart') { Restart-Service -InputObject $service -Force }
    else { throw 'Acci��n de servicio no vǭlida' }
    $verify = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop | Select-Object -First 1
    [pscustomobject]@{ serviceName = [string]$verify.Name; status = [string]$verify.State; startMode = [string]$verify.StartMode }
  } elseif ($mode -eq 'setWindowsServiceStartupType') {
    $serviceName = [string]$req.serviceName
    $startupType = [string]$req.startupType
    if ($startupType -eq 'automatic') { $resolved = 'Automatic' }
    elseif ($startupType -eq 'manual') { $resolved = 'Manual' }
    elseif ($startupType -eq 'disabled') { $resolved = 'Disabled' }
    else { throw 'Tipo de inicio no vǭlido' }
    Set-Service -Name $serviceName -StartupType $resolved -ErrorAction Stop
    $verify = Get-CimInstance Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop | Select-Object -First 1
    [pscustomobject]@{ serviceName = [string]$verify.Name; status = [string]$verify.State; startMode = [string]$verify.StartMode }
  } elseif ($mode -eq 'firewallRuleExists') {
    $ruleName = [string]$req.ruleName
    $rules = @(Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)
    [pscustomobject]@{ exists = ($rules.Count -gt 0); count = [int]$rules.Count }
  } elseif ($mode -eq 'firewallRuleSnapshot') {
    $ruleName = [string]$req.ruleName
    $rules = @(Get-NetFirewallRule -DisplayName $ruleName -ErrorAction Stop)
    if ($rules.Count -eq 0) { throw 'Regla de firewall no encontrada' }
    if ($rules.Count -gt 1) { throw 'El nombre de la regla de firewall es ambiguo' }
    $rule = $rules[0]
    $port = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue | Select-Object -First 1
    $addr = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue | Select-Object -First 1
    $app = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue | Select-Object -First 1
    $svc = Get-NetFirewallServiceFilter -AssociatedNetFirewallRule $rule -ErrorAction SilentlyContinue | Select-Object -First 1
    [pscustomobject]@{
      name = [string]$rule.DisplayName
      enabled = ([string]$rule.Enabled -eq 'True')
      direction = [string]$rule.Direction
      action = [string]$rule.Action
      profile = [string]$rule.Profile
      protocol = if ($port) { [string]$port.Protocol } else { $null }
      localPort = if ($port) { (@($port.LocalPort) -join ',') } else { $null }
      remoteAddress = if ($addr) { (@($addr.RemoteAddress) -join ',') } else { $null }
      program = if ($app) { [string]$app.Program } else { $null }
      service = if ($svc) { [string]$svc.Service } else { $null }
      description = ([string]$rule.Description)
    }
  } elseif ($mode -eq 'restoreFirewallRule') {
    $snap = $req.snapshot
    $ruleName = [string]$snap.name
    $existing = @(Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)
    if ($existing.Count -gt 1) { throw 'El nombre de la regla de firewall es ambiguo' }
    if ($existing.Count -eq 1) {
      $current = $existing[0]
      $changed = @{}
      if ([string]$current.Action -ne [string]$snap.action) { $changed['Action'] = [string]$snap.action }
      if ([string]$current.Profile -ne [string]$snap.profile) { $changed['Profile'] = [string]$snap.profile }
      $wantEnabled = [string]([bool]$snap.enabled)
      if (([string]$current.Enabled -eq 'True') -ne [bool]$snap.enabled) { $changed['Enabled'] = $(if ([bool]$snap.enabled) { 'True' } else { 'False' }) }
      if ($changed.Count -gt 0) { Set-NetFirewallRule -InputObject $current @changed -ErrorAction Stop }
    }
    if ($existing.Count -eq 0) {
      $ruleParams = @{
        DisplayName = $ruleName
        Direction = [string]$snap.direction
        Action = [string]$snap.action
        Enabled = $(if ([bool]$snap.enabled) { 'True' } else { 'False' })
      }
      if ($snap.profile) { $ruleParams['Profile'] = [string]$snap.profile }
      if ($snap.protocol) { $ruleParams['Protocol'] = [string]$snap.protocol }
      if ($snap.localPort -and [string]$snap.localPort -ne '*' -and [string]$snap.localPort -ne 'Any') { $ruleParams['LocalPort'] = [string]$snap.localPort }
      if ($snap.remoteAddress -and [string]$snap.remoteAddress -ne '*' -and [string]$snap.remoteAddress -ne 'Any') { $ruleParams['RemoteAddress'] = [string]$snap.remoteAddress }
      if ($snap.program -and [string]$snap.program -ne 'Any') { $ruleParams['Program'] = [string]$snap.program }
      if ($snap.service -and [string]$snap.service -ne 'Any') { $ruleParams['Service'] = [string]$snap.service }
      if ($snap.description) { $ruleParams['Description'] = [string]$snap.description }
      New-NetFirewallRule @ruleParams -ErrorAction Stop | Out-Null
    }
    $verify = @(Get-NetFirewallRule -DisplayName $ruleName -ErrorAction Stop)
    if ($verify.Count -ne 1) { throw 'No se pudo verificar la regla de firewall restaurada' }
    [pscustomobject]@{
      name = [string]$verify[0].DisplayName
      enabled = ([string]$verify[0].Enabled -eq 'True')
      profile = [string]$verify[0].Profile
      direction = [string]$verify[0].Direction
      action = [string]$verify[0].Action
    }
  } elseif ($mode -eq 'createFirewallRule') {
    $ruleName = [string]$req.ruleName
    $existing = @(Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue)
    if ($existing.Count -gt 0) { throw 'La regla de firewall ya existe' }
    $direction = switch ([string]$req.direction) { 'inbound' { 'Inbound' } 'outbound' { 'Outbound' } default { throw 'Direcci��n no vǭlida' } }
    $action = switch ([string]$req.action) { 'allow' { 'Allow' } 'block' { 'Block' } default { throw 'Acci��n no vǭlida' } }
    $protocol = switch ([string]$req.protocol) { 'tcp' { 'TCP' } 'udp' { 'UDP' } 'icmpv4' { 'ICMPv4' } default { throw 'Protocolo no vǭlido' } }
    $profile = switch ([string]$req.profile) { 'any' { 'Any' } 'domain' { 'Domain' } 'private' { 'Private' } 'public' { 'Public' } default { throw 'Perfil no vǭlido' } }
    $ruleParams = @{ DisplayName = $ruleName; Direction = $direction; Action = $action; Protocol = $protocol; Profile = $profile; Enabled = 'True' }
    if ($null -ne $req.localPort -and [string]$req.localPort -ne '') { $ruleParams['LocalPort'] = [string]$req.localPort }
    New-NetFirewallRule @ruleParams -ErrorAction Stop | Out-Null
    $verify = @(Get-NetFirewallRule -DisplayName $ruleName -ErrorAction Stop)
    if ($verify.Count -ne 1) { throw 'No se pudo verificar la regla de firewall creada' }
    [pscustomobject]@{
      name = [string]$verify[0].DisplayName
      enabled = ([string]$verify[0].Enabled -eq 'True')
      profile = [string]$verify[0].Profile
      direction = [string]$verify[0].Direction
      action = [string]$verify[0].Action
    }
  } elseif ($mode -eq 'updateFirewallRule') {
    $ruleName = [string]$req.ruleName
    $rules = @(Get-NetFirewallRule -DisplayName $ruleName -ErrorAction Stop)
    if ($rules.Count -eq 0) { throw 'Regla de firewall no encontrada' }
    if ($rules.Count -gt 1) { throw 'El nombre de la regla de firewall es ambiguo' }
    $changes = @{ InputObject = $rules[0] }
    $action = [string]$req.action
    if ($action -eq 'allow') { $changes['Action'] = 'Allow' }
    elseif ($action -eq 'block') { $changes['Action'] = 'Block' }
    elseif ($action -ne '') { throw 'Acción de regla no válida' }
    $profile = [string]$req.profile
    if ($profile -eq 'any') { $changes['Profile'] = 'Any' }
    elseif ($profile -eq 'domain') { $changes['Profile'] = 'Domain' }
    elseif ($profile -eq 'private') { $changes['Profile'] = 'Private' }
    elseif ($profile -eq 'public') { $changes['Profile'] = 'Public' }
    elseif ($profile -ne '') { throw 'Perfil de regla no válido' }
    if ($changes.Keys.Count -le 1) { throw 'No se indicaron cambios para la regla de firewall' }
    Set-NetFirewallRule @changes -ErrorAction Stop
    $verify = @(Get-NetFirewallRule -DisplayName $ruleName -ErrorAction Stop)
    if ($verify.Count -ne 1) { throw 'No se pudo verificar la regla de firewall actualizada' }
    [pscustomobject]@{
      name = [string]$verify[0].DisplayName
      enabled = ([string]$verify[0].Enabled -eq 'True')
      profile = [string]$verify[0].Profile
      direction = [string]$verify[0].Direction
      action = [string]$verify[0].Action
    }
  } elseif ($mode -eq 'deleteFirewallRule') {
    $ruleName = [string]$req.ruleName
    $rules = @(Get-NetFirewallRule -DisplayName $ruleName -ErrorAction Stop)
    if ($rules.Count -eq 0) { throw 'Regla de firewall no encontrada' }
    if ($rules.Count -gt 1) { throw 'El nombre de la regla de firewall es ambiguo' }
    Remove-NetFirewallRule -InputObject $rules[0] -ErrorAction Stop
    $true
  } elseif ($mode -eq 'localGroupMemberState' -or $mode -eq 'setLocalGroupMember') {
    $sid = [string]$req.groupSid
    $member = [string]$req.member
    $group = Get-LocalGroup -SID $sid -ErrorAction Stop
    $members = @(Get-LocalGroupMember -Group $group -ErrorAction SilentlyContinue)
    $present = @($members | Where-Object { ([string]$_.Name).Split('\')[-1] -ieq $member }).Count -gt 0
    if ($mode -eq 'setLocalGroupMember') {
      $want = [bool]$req.present
      if ($want -and -not $present) { Add-LocalGroupMember -Group $group -Member $member -ErrorAction Stop }
      elseif (-not $want -and $present) { Remove-LocalGroupMember -Group $group -Member $member -ErrorAction Stop }
      $members = @(Get-LocalGroupMember -Group $group -ErrorAction SilentlyContinue)
      $present = @($members | Where-Object { ([string]$_.Name).Split('\')[-1] -ieq $member }).Count -gt 0
    }
    [pscustomobject]@{ groupSid = $sid; member = $member; present = $present }
  } elseif ($mode -eq 'localUserState' -or $mode -eq 'setLocalUserEnabled') {
    $userName = [string]$req.userName
    if ($mode -eq 'setLocalUserEnabled') {
      $want = [bool]$req.enabled
      if ($want) { Enable-LocalUser -Name $userName -ErrorAction Stop }
      else { Disable-LocalUser -Name $userName -ErrorAction Stop }
    }
    $user = Get-LocalUser -Name $userName -ErrorAction Stop
    [pscustomobject]@{ userName = [string]$user.Name; enabled = [bool]$user.Enabled }
  } elseif ($mode -eq 'windowsLocalUserState') {
    $userName = [string]$req.userName
    $user = Get-LocalUser -Name $userName -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $user) {
      [pscustomobject]@{ userName = $userName; exists = $false; enabled = $null; description = $null }
    } else {
      [pscustomobject]@{
        userName = [string]$user.Name
        exists = $true
        enabled = [bool]$user.Enabled
        description = if ($user.Description) { [string]$user.Description } else { $null }
      }
    }
  } elseif ($mode -eq 'createWindowsLocalUser') {
    $userName = [string]$req.userName
    $existing = Get-LocalUser -Name $userName -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $existing) { throw 'El usuario local ya existe' }
    $securePassword = ConvertTo-SecureString -String ([string]$req.password) -AsPlainText -Force
    $createParams = @{ Name = $userName; Password = $securePassword; ErrorAction = 'Stop' }
    if ($req.description) { $createParams['Description'] = [string]$req.description }
    New-LocalUser @createParams | Out-Null
    $verify = Get-LocalUser -Name $userName -ErrorAction Stop | Select-Object -First 1
    [pscustomobject]@{
      userName = [string]$verify.Name
      exists = $true
      enabled = [bool]$verify.Enabled
      description = if ($verify.Description) { [string]$verify.Description } else { $null }
    }
  } elseif ($mode -eq 'setWindowsLocalUserPassword') {
    $userName = [string]$req.userName
    $user = Get-LocalUser -Name $userName -ErrorAction Stop | Select-Object -First 1
    $securePassword = ConvertTo-SecureString -String ([string]$req.password) -AsPlainText -Force
    Set-LocalUser -Name $user.Name -Password $securePassword -ErrorAction Stop
    $verify = Get-LocalUser -Name $userName -ErrorAction Stop | Select-Object -First 1
    [pscustomobject]@{
      userName = [string]$verify.Name
      exists = $true
      enabled = [bool]$verify.Enabled
      description = if ($verify.Description) { [string]$verify.Description } else { $null }
    }
  } elseif ($mode -eq 'setWindowsLocalUserDescription') {
    $userName = [string]$req.userName
    $user = Get-LocalUser -Name $userName -ErrorAction Stop | Select-Object -First 1
    Set-LocalUser -Name $user.Name -Description ([string]$req.description) -ErrorAction Stop
    $verify = Get-LocalUser -Name $userName -ErrorAction Stop | Select-Object -First 1
    [pscustomobject]@{
      userName = [string]$verify.Name
      exists = $true
      enabled = [bool]$verify.Enabled
      description = if ($verify.Description) { [string]$verify.Description } else { $null }
    }
  } elseif ($mode -eq 'removeWindowsLocalUser') {
    $userName = [string]$req.userName
    $user = Get-LocalUser -Name $userName -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $user) { Remove-LocalUser -Name $user.Name -ErrorAction Stop }
    [pscustomobject]@{ userName = $userName; exists = $false; enabled = $null; description = $null }
  } elseif ($mode -eq 'windowsLocalUsers') {
    $users = @()
    $groups = @()
    try {
      $users = @(Get-LocalUser -ErrorAction Stop | Sort-Object Name | Select-Object -First 200 | ForEach-Object {
        [pscustomobject]@{
          name = [string]$_.Name
          sid = if ($_.SID) { [string]$_.SID.Value } else { $null }
          enabled = [bool]$_.Enabled
          description = if ($_.Description) { [string]$_.Description } else { $null }
          lastLogon = Format-DateTimeIso $_.LastLogon
          passwordExpires = Format-DateTimeIso $_.PasswordExpires
        }
      })
      $groups = @(Get-LocalGroup -ErrorAction Stop | Sort-Object Name | Select-Object -First 50 | ForEach-Object {
        $group = $_
        $members = @()
        try {
          $members = @(Get-LocalGroupMember -Group $group.Name -ErrorAction Stop | Sort-Object Name | Select-Object -First 25 | ForEach-Object { [string]$_.Name })
        } catch { $members = @() }
        [pscustomobject]@{
          name = [string]$group.Name
          sid = if ($group.SID) { [string]$group.SID.Value } else { $null }
          description = if ($group.Description) { [string]$group.Description } else { $null }
          members = @($members)
        }
      })
    } catch {
      try {
        $users = @(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" -ErrorAction Stop | Sort-Object Name | Select-Object -First 200 | ForEach-Object {
          [pscustomobject]@{
            name = [string]$_.Name
            sid = if ($_.SID) { [string]$_.SID } else { $null }
            enabled = (-not [bool]$_.Disabled)
            description = if ($_.Description) { [string]$_.Description } else { $null }
            lastLogon = $null
            passwordExpires = $null
          }
        })
        $groups = @(Get-CimInstance Win32_Group -Filter "LocalAccount=True" -ErrorAction Stop | Sort-Object Name | Select-Object -First 50 | ForEach-Object {
          [pscustomobject]@{
            name = [string]$_.Name
            sid = if ($_.SID) { [string]$_.SID } else { $null }
            description = if ($_.Description) { [string]$_.Description } else { $null }
            members = @()
          }
        })
      } catch { throw 'No se pudieron consultar los usuarios locales de Windows' }
    }
    [pscustomobject]@{ supported = $true; users = @($users); groups = @($groups) }
  } elseif ($mode -eq 'rdpState' -or $mode -eq 'setRdpEnabled') {
    $rdpPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    if ($mode -eq 'setRdpEnabled') {
      $deny = if ([bool]$req.enabled) { 0 } else { 1 }
      Set-ItemProperty -Path $rdpPath -Name 'fDenyTSConnections' -Type DWord -Value $deny -ErrorAction Stop
    }
    $verify = Get-ItemProperty -Path $rdpPath -Name 'fDenyTSConnections' -ErrorAction Stop
    [pscustomobject]@{ enabled = ([int]$verify.fDenyTSConnections -eq 0) }
  } elseif ($mode -eq 'iisSiteState' -or $mode -eq 'setIisSiteState') {
    Import-Module WebAdministration -ErrorAction Stop
    $siteName = [string]$req.siteName
    if ($mode -eq 'setIisSiteState') {
      $state = [string]$req.state
      if ($state -eq 'started') { Start-Website -Name $siteName -ErrorAction Stop }
      elseif ($state -eq 'stopped') { Stop-Website -Name $siteName -ErrorAction Stop }
      else { throw 'Estado de sitio IIS no vǭlido' }
    }
    $site = Get-Website -Name $siteName -ErrorAction Stop
    [pscustomobject]@{ siteName = [string]$site.Name; state = ([string]$site.State).ToLower() }
  } elseif ($mode -eq 'iisAppPoolState' -or $mode -eq 'setIisAppPoolState') {
    Import-Module WebAdministration -ErrorAction Stop
    $appPoolName = [string]$req.appPoolName
    if ($mode -eq 'setIisAppPoolState') {
      $state = [string]$req.state
      if ($state -eq 'started') { Start-WebAppPool -Name $appPoolName -ErrorAction Stop }
      elseif ($state -eq 'stopped') { Stop-WebAppPool -Name $appPoolName -ErrorAction Stop }
      else { throw 'Estado de pool IIS no vǭlido' }
    }
    $verify = Get-WebAppPoolState -Name $appPoolName -ErrorAction Stop
    [pscustomobject]@{ appPoolName = $appPoolName; state = ([string]$verify.Value).ToLower() }
  } elseif ($mode -eq 'iisInventory') {
    $webAdminModule = Get-Module -ListAvailable -Name WebAdministration -ErrorAction SilentlyContinue
    $w3svcService = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
    if ($null -eq $webAdminModule -or $null -eq $w3svcService) {
      return [pscustomobject]@{ supported = $false; sites = @(); appPools = @(); applications = @(); virtualDirectories = @() }
    }
    Import-Module WebAdministration -ErrorAction Stop
    $sites = @(Get-Website -ErrorAction Stop | Select-Object -First 100 | ForEach-Object {
      $site = $_
      $bindings = @($site.Bindings.Collection | Select-Object -First 50 | ForEach-Object {
        $binding = $_
        $certHash = $null
        try { if ($binding.certificateHash) { $certHash = ([string]$binding.certificateHash).ToUpper() } } catch {}
        $sslFlags = $null
        try { if ($null -ne $binding.sslFlags) { $sslFlags = [string]$binding.sslFlags } } catch {}
        [pscustomobject]@{ protocol = [string]$binding.protocol; bindingInformation = [string]$binding.bindingInformation; certificateThumbprint = $certHash; sslFlags = $sslFlags }
      })
      $physicalPath = $null
      try { if ($site.PhysicalPath) { $physicalPath = [Environment]::ExpandEnvironmentVariables([string]$site.PhysicalPath) } } catch {}
      $logDirectory = $null
      try { if ($site.logFile.directory) { $logDirectory = [Environment]::ExpandEnvironmentVariables([string]$site.logFile.directory) } } catch {}
      [pscustomobject]@{ name = [string]$site.Name; state = ([string]$site.State).ToLower(); physicalPath = $physicalPath; logDirectory = $logDirectory; bindings = $bindings }
    })
    $pools = @(Get-ChildItem 'IIS:\AppPools' -ErrorAction Stop | Select-Object -First 100 | ForEach-Object {
      $poolState = (Get-WebAppPoolState -Name $_.Name -ErrorAction SilentlyContinue).Value
      [pscustomobject]@{ name = [string]$_.Name; state = ([string]$poolState).ToLower(); managedRuntimeVersion = [string]$_.managedRuntimeVersion }
    })
    $applications = @(Get-WebApplication -ErrorAction SilentlyContinue | Select-Object -First 200 | ForEach-Object {
      [pscustomobject]@{
        siteName = [string]$_.Website
        path = [string]$_.Path
        applicationPool = if ($_.applicationPool) { [string]$_.applicationPool } else { $null }
        physicalPath = if ($_.PhysicalPath) { [Environment]::ExpandEnvironmentVariables([string]$_.PhysicalPath) } else { $null }
        enabledProtocols = if ($_.enabledProtocols) { [string]$_.enabledProtocols } else { $null }
      }
    })
    $virtualDirectories = @()
    foreach ($siteInfo in $sites) {
      try {
        $virtualDirectories += @(Get-WebVirtualDirectory -Site $siteInfo.name -ErrorAction SilentlyContinue | Select-Object -First 100 | ForEach-Object {
          [pscustomobject]@{
            siteName = [string]$siteInfo.name
            path = if ($_.Path) { [string]$_.Path } else { $null }
            physicalPath = if ($_.PhysicalPath) { [Environment]::ExpandEnvironmentVariables([string]$_.PhysicalPath) } else { $null }
            applicationPool = if ($_.applicationPool) { [string]$_.applicationPool } else { $null }
          }
        })
      } catch {}
    }
    [pscustomobject]@{ supported = $true; sites = @($sites); appPools = @($pools); applications = @($applications); virtualDirectories = @($virtualDirectories) }
  } elseif ($mode -eq 'recycleIisAppPool') {
    Import-Module WebAdministration -ErrorAction Stop
    $appPoolName = [string]$req.appPoolName
    $current = Get-WebAppPoolState -Name $appPoolName -ErrorAction Stop
    if (([string]$current.Value).ToLower() -ne 'started') { throw 'El pool IIS debe estar iniciado para reciclarse' }
    Restart-WebAppPool -Name $appPoolName -ErrorAction Stop
    $deadline = (Get-Date).AddSeconds(5)
    do {
      $verify = Get-WebAppPoolState -Name $appPoolName -ErrorAction Stop
      if (([string]$verify.Value).ToLower() -eq 'started') { break }
      Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)
    [pscustomobject]@{ appPoolName = $appPoolName; state = ([string]$verify.Value).ToLower() }
  } elseif ($mode -eq 'iisBindingState') {
    $siteName = [string]$req.siteName
    $protocol = [string]$req.protocol
    $port = [int]$req.port
    $hostHeader = if ($req.hostHeader) { [string]$req.hostHeader } else { '' }
    Get-IisBindingStateObject $siteName $protocol $port $hostHeader
  } elseif ($mode -eq 'addIisBinding') {
    Import-Module WebAdministration -ErrorAction Stop
    $siteName = [string]$req.siteName
    $protocol = [string]$req.protocol
    $port = [int]$req.port
    $hostHeader = if ($req.hostHeader) { [string]$req.hostHeader } else { '' }
    $existing = Get-IisBindingStateObject $siteName $protocol $port $hostHeader
    if ($existing.exists) { throw 'Ya existe un binding IIS con ese protocolo, puerto y host' }
    $newParams = @{ Name = $siteName; Protocol = $protocol; Port = $port; ErrorAction = 'Stop' }
    if ($hostHeader) { $newParams['HostHeader'] = $hostHeader }
    New-WebBinding @newParams | Out-Null
    if ($protocol -eq 'https' -and $req.certificateThumbprint) {
      $thumbprint = ([string]$req.certificateThumbprint).ToUpper()
      $lookup = @{ Name = $siteName; Protocol = 'https'; Port = $port; ErrorAction = 'Stop' }
      if ($hostHeader) { $lookup['HostHeader'] = $hostHeader }
      $binding = Get-WebBinding @lookup | Select-Object -First 1
      if ($null -eq $binding) { throw 'No se encontró el binding HTTPS creado' }
      $binding.AddSslCertificate($thumbprint, 'my')
    }
    $state = Get-IisBindingStateObject $siteName $protocol $port $hostHeader
    if (-not $state.exists) { throw 'No se pudo verificar el binding IIS creado' }
    $state
  } elseif ($mode -eq 'removeIisBinding') {
    Import-Module WebAdministration -ErrorAction Stop
    $siteName = [string]$req.siteName
    $protocol = [string]$req.protocol
    $port = [int]$req.port
    $hostHeader = if ($req.hostHeader) { [string]$req.hostHeader } else { '' }
    $existing = Get-IisBindingStateObject $siteName $protocol $port $hostHeader
    if (-not $existing.exists) { throw 'El binding IIS no existe' }
    $removeParams = @{ Name = $siteName; Protocol = $protocol; Port = $port; ErrorAction = 'Stop' }
    if ($hostHeader) { $removeParams['HostHeader'] = $hostHeader }
    Remove-WebBinding @removeParams
    $state = Get-IisBindingStateObject $siteName $protocol $port $hostHeader
    if ($state.exists) { throw 'No se pudo verificar la eliminación del binding IIS' }
    $state
  } elseif ($mode -eq 'iisAppPoolStartMode' -or $mode -eq 'setIisAppPoolStartMode') {
    Import-Module WebAdministration -ErrorAction Stop
    $appPoolName = [string]$req.appPoolName
    if ($mode -eq 'setIisAppPoolStartMode') {
      $startMode = [string]$req.startMode
      if ($startMode -eq 'alwaysrunning') { $targetMode = 'AlwaysRunning' }
      elseif ($startMode -eq 'ondemand') { $targetMode = 'OnDemand' }
      else { throw 'Modo de inicio de AppPool no válido' }
      Set-ItemProperty -Path ('IIS:\AppPools\' + $appPoolName) -Name startMode -Value $targetMode -ErrorAction Stop
    }
    $verify = Get-Item ('IIS:\AppPools\' + $appPoolName) -ErrorAction Stop
    [pscustomobject]@{ appPoolName = $appPoolName; startMode = ([string]$verify.startMode).ToLower() }
  } elseif ($mode -eq 'windowsUpdateStatus') {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $results = @()
    foreach ($kb in @($req.kbArticleIds)) {
      $kbValue = ([string]$kb).ToUpper()
      $number = $kbValue -replace '^KB',''
      $pending = $false
      $installed = $false
      $title = $null
      try {
        $pendingResult = $searcher.Search("IsInstalled=0 and IsHidden=0 and KBArticleIDs='$number'")
        if (@($pendingResult.Updates).Count -gt 0) {
          $pending = $true
          $title = [string]$pendingResult.Updates.Item(0).Title
        }
      } catch {}
      try {
        $installedResult = $searcher.Search("IsInstalled=1 and KBArticleIDs='$number'")
        if (@($installedResult.Updates).Count -gt 0) {
          $installed = $true
          if (-not $title) { $title = [string]$installedResult.Updates.Item(0).Title }
        }
      } catch {}
      $results += [pscustomobject]@{ kb = $kbValue; title = $title; pending = $pending; installed = $installed }
    }
    [pscustomobject]@{ updates = @($results) }
  } elseif ($mode -eq 'installWindowsUpdates') {
    $kbList = @($req.kbArticleIds | ForEach-Object { ([string]$_).ToUpper() })
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $result = $searcher.Search("IsInstalled=0 and IsHidden=0")
    $selected = New-Object -ComObject Microsoft.Update.UpdateColl
    $found = @()
    foreach ($update in @($result.Updates)) {
      $updateKbs = @($update.KBArticleIDs | ForEach-Object { 'KB' + [string]$_ })
      $matching = @($updateKbs | Where-Object { $kbList -contains $_ })
      if ($matching.Count -gt 0) {
        if (-not $update.EulaAccepted) { try { $update.AcceptEula() } catch {} }
        [void]$selected.Add($update)
        foreach ($kbMatch in $matching) { $found += $kbMatch }
      }
    }
    $missing = @($kbList | Where-Object { $found -notcontains $_ })
    if ($missing.Count -gt 0) { throw ('No se encontraron actualizaciones pendientes: ' + ($missing -join ', ')) }
    if ($selected.Count -eq 0) { throw 'No hay actualizaciones para instalar' }
    $downloader = $session.CreateUpdateDownloader()
    $downloader.Updates = $selected
    $downloadResult = $downloader.Download()
    if ($downloadResult.ResultCode -notin @(2, 3)) { throw ('La descarga de actualizaciones falló con código ' + $downloadResult.ResultCode) }
    $installer = $session.CreateUpdateInstaller()
    $installer.Updates = $selected
    $installResult = $installer.Install()
    if ($installResult.ResultCode -notin @(2, 3)) { throw ('La instalación de actualizaciones falló con código ' + $installResult.ResultCode) }
    [pscustomobject]@{ installed = @($found | Select-Object -Unique); rebootRequired = [bool]$installResult.RebootRequired }
  } elseif ($mode -eq 'windowsUpdateCompliance') {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $pendingRows = @()
    $historyRows = @()
    $truncated = $false
    $lastSearchAt = $null
    try { if ($session.LastSearchTime) { $lastSearchAt = ([datetime]$session.LastSearchTime).ToUniversalTime().ToString('o') } } catch {}
    $result = $searcher.Search("IsInstalled=0 and IsHidden=0")
    $updates = @($result.Updates)
    if ($updates.Count -gt 100) { $truncated = $true }
    foreach ($update in ($updates | Select-Object -First 100)) {
      $categories = @()
      $categoryIds = @()
      try {
        foreach ($cat in @($update.Categories)) {
          if ($cat.Name) { $categories += [string]$cat.Name }
          if ($cat.CategoryID) { $categoryIds += [string]$cat.CategoryID }
        }
      } catch {}
      $severity = $null
      try { if ($update.MsrcSeverity) { $severity = [string]$update.MsrcSeverity } } catch {}
      $severityKey = 'unspecified'
      $severityText = if ($severity) { $severity.ToLower() } else { '' }
      if ($severityText -match 'critical') { $severityKey = 'critical' }
      elseif ($severityText -match 'important') { $severityKey = 'important' }
      elseif ($severityText -match 'moderate') { $severityKey = 'moderate' }
      elseif ($severityText -match 'low') { $severityKey = 'low' }
      $requiresReboot = $false
      try { $requiresReboot = ([int]$update.InstallationBehavior.RebootBehavior -ne 0) } catch {}
      $sizeBytes = $null
      try { if ($update.MaxDownloadSize) { $sizeBytes = [int64]$update.MaxDownloadSize } } catch {}
      $kbs = @($update.KBArticleIDs | ForEach-Object { 'KB' + [string]$_ })
      if ($kbs.Count -eq 0) { $kbs = @($null) }
      foreach ($kb in $kbs) {
        $pendingRows += [pscustomobject]@{
          kb = if ($kb) { [string]$kb } else { $null }
          title = if ($update.Title) { [string]$update.Title } else { '' }
          categories = @($categories | Select-Object -Unique)
          categoryIds = @($categoryIds | Select-Object -Unique)
          severity = $severity
          severityKey = $severityKey
          requiresReboot = $requiresReboot
          isDownloaded = [bool]$update.IsDownloaded
          eulaAccepted = [bool]$update.EulaAccepted
          sizeBytes = $sizeBytes
        }
      }
    }
    try {
      $historyCount = [int]$searcher.GetTotalHistoryCount()
      if ($historyCount -gt 20) { $truncated = $true }
      $history = $searcher.QueryHistory(0, [Math]::Min($historyCount, 20))
      foreach ($entry in @($history)) {
        $entryDate = $null
        try { if ($entry.Date) { $entryDate = ([datetime]$entry.Date).ToUniversalTime().ToString('o') } } catch {}
        $entryKb = $null
        try {
          $entryKbs = @($entry.KBArticleIDs)
          if ($entryKbs.Count -gt 0 -and $entryKbs[0]) { $entryKb = 'KB' + [string]$entryKbs[0] }
        } catch {}
        $historyRows += [pscustomobject]@{
          title = if ($entry.Title) { [string]$entry.Title } else { '' }
          date = $entryDate
          operation = if ($null -ne $entry.Operation) { [string]$entry.Operation } else { $null }
          resultCode = if ($null -ne $entry.ResultCode) { [string]$entry.ResultCode } else { $null }
          kb = $entryKb
        }
      }
    } catch {}
    $rebootRequired = $false
    try {
      $systemInfo = New-Object -ComObject Microsoft.Update.SystemInfo
      $rebootRequired = [bool]$systemInfo.RebootRequired
    } catch {}
    [pscustomobject]@{
      supported = $true
      pending = @($pendingRows | Select-Object -First 100)
      history = @($historyRows | Select-Object -First 20)
      rebootRequired = $rebootRequired
      truncated = $truncated
      lastSearchAt = $lastSearchAt
    }
  } elseif ($mode -eq 'installWindowsUpdatesByCategory') {
    $categoryName = [string]$req.category
    $maxUpdates = [int]$req.maxUpdates
    if ($maxUpdates -lt 1 -or $maxUpdates -gt 20) { throw 'El máximo de actualizaciones debe estar entre 1 y 20' }
    $categoryIds = @{
      security = '0fa1201d-4330-4fa8-8ae9-b877473b6441'
      critical = 'e6cf1350-c01b-414d-a61f-263d14d133b4'
      definition = 'e0789628-ce08-4437-be74-2495b842f43b'
    }
    if (-not $categoryIds.ContainsKey($categoryName)) { throw 'Categoría de actualizaciones no válida' }
    $targetCategoryId = [string]$categoryIds[$categoryName]
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $result = $searcher.Search("IsInstalled=0 and IsHidden=0")
    $selected = New-Object -ComObject Microsoft.Update.UpdateColl
    $installed = @()
    foreach ($update in @($result.Updates)) {
      if ($selected.Count -ge $maxUpdates) { break }
      $updateCategoryIds = @()
      try { $updateCategoryIds = @($update.Categories | ForEach-Object { [string]$_.CategoryID }) } catch {}
      if ($updateCategoryIds -notcontains $targetCategoryId) { continue }
      if (-not $update.EulaAccepted) { try { $update.AcceptEula() } catch {} }
      [void]$selected.Add($update)
      $updateKbs = @($update.KBArticleIDs | ForEach-Object { 'KB' + [string]$_ })
      if ($updateKbs.Count -gt 0) { foreach ($kb in $updateKbs) { $installed += [string]$kb } }
      elseif ($update.Title) { $installed += [string]$update.Title }
    }
    if ($selected.Count -eq 0) { throw 'No hay actualizaciones pendientes para la categoría indicada' }
    $downloader = $session.CreateUpdateDownloader()
    $downloader.Updates = $selected
    $downloadResult = $downloader.Download()
    if ($downloadResult.ResultCode -notin @(2, 3)) { throw ('La descarga de actualizaciones falló con código ' + $downloadResult.ResultCode) }
    $installer = $session.CreateUpdateInstaller()
    $installer.Updates = $selected
    $installResult = $installer.Install()
    if ($installResult.ResultCode -notin @(2, 3)) { throw ('La instalación de actualizaciones falló con código ' + $installResult.ResultCode) }
    [pscustomobject]@{ installed = @($installed | Select-Object -Unique); rebootRequired = [bool]$installResult.RebootRequired }
  } elseif ($mode -eq 'scheduledPowerAction' -or $mode -eq 'schedulePowerAction' -or $mode -eq 'cancelScheduledPowerAction') {
    $taskPath = '\InfraOps\'
    $taskName = 'PowerAction'
    if ($mode -eq 'schedulePowerAction') {
      $action = [string]$req.action
      if ($action -ne 'restart' -and $action -ne 'shutdown') { throw 'La acción de energía no es válida' }
      $delay = [int]$req.delaySeconds
      if ($delay -lt 30 -or $delay -gt 3600) { throw 'El aviso de energía debe estar entre 30 y 3600 segundos' }
      $shutdownFlag = if ($action -eq 'restart') { '/r' } else { '/s' }
      $message = if ($action -eq 'restart') { 'InfraOps reinicio programado' } else { 'InfraOps apagado programado' }
      $quote = [char]34
      $argument = "$shutdownFlag /t 0 /f /d p:4:1 /c $quote$message$quote"
      $taskAction = New-ScheduledTaskAction -Execute 'shutdown.exe' -Argument $argument
      $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds($delay)
      $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
      $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
      Register-ScheduledTask -TaskPath $taskPath -TaskName $taskName -Action $taskAction -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    } elseif ($mode -eq 'cancelScheduledPowerAction') {
      Unregister-ScheduledTask -TaskPath $taskPath -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
    }
    $task = Get-ScheduledTask -TaskPath $taskPath -TaskName $taskName -ErrorAction SilentlyContinue
    if ($null -eq $task) {
      [pscustomobject]@{ scheduled = $false; action = $null; scheduledAt = $null }
    } else {
      $arguments = [string]$task.Actions[0].Arguments
      $scheduledAction = if ($arguments -match '(?i)(^|\s)/r(\s|$)') { 'restart' } elseif ($arguments -match '(?i)(^|\s)/s(\s|$)') { 'shutdown' } else { $null }
      $info = Get-ScheduledTaskInfo -TaskPath $taskPath -TaskName $taskName
      $scheduledAt = $null
      try { if ($info.NextRunTime) { $scheduledAt = ([datetime]$info.NextRunTime).ToUniversalTime().ToString('o') } } catch {}
      [pscustomobject]@{ scheduled = $true; action = $scheduledAction; scheduledAt = $scheduledAt }
    }
  } elseif ($mode -eq 'windowsFeatures') {
    $source = $null
    $features = @()
    try {
      $features = @(Get-WindowsFeature -ErrorAction Stop | Select-Object -First 200 | ForEach-Object {
        [pscustomobject]@{ name = [string]$_.Name; displayName = [string]$_.DisplayName; state = [string]$_.InstallState }
      })
      $source = 'windows_feature'
    } catch {
      try {
        $features = @(Get-WindowsOptionalFeature -Online -ErrorAction Stop | Select-Object -First 200 | ForEach-Object {
          [pscustomobject]@{ name = [string]$_.FeatureName; displayName = [string]$_.FeatureName; state = [string]$_.State }
        })
        $source = 'optional_feature'
      } catch {
        throw 'No se pudieron consultar las características de Windows'
      }
    }
    [pscustomobject]@{ supported = $true; source = $source; features = @($features) }
  } elseif ($mode -eq 'windowsVolumes') {
    $bitLockerAvailable = $false
    $bitLocker = @{}
    try {
      foreach ($bv in @(Get-BitLockerVolume -ErrorAction Stop)) {
        $mount = ([string]$bv.MountPoint).TrimEnd('\')
        if ($mount) { $bitLocker[$mount] = $bv }
      }
      $bitLockerAvailable = $true
    } catch { $bitLockerAvailable = $false }
    $rawVolumes = @()
    for ($attempt = 0; $attempt -lt 2 -and $rawVolumes.Count -eq 0; $attempt++) {
      if ($attempt -gt 0) { Start-Sleep -Milliseconds 400 }
      try { $rawVolumes = @(Get-Volume -ErrorAction Stop | Where-Object { $_.DriveLetter }) } catch { $rawVolumes = @() }
    }
    $volumes = @()
    if ($rawVolumes.Count -gt 0) {
      $volumes = @($rawVolumes | Select-Object -First 50 | ForEach-Object {
        $letter = ([string]$_.DriveLetter).TrimEnd(':')
        $mount = $letter + ':'
        $bl = $bitLocker[$mount]
        [pscustomobject]@{
          driveLetter = $letter
          label = if ($_.FileSystemLabel) { [string]$_.FileSystemLabel } else { $null }
          fileSystem = if ($_.FileSystem) { [string]$_.FileSystem } else { $null }
          healthStatus = if ($_.HealthStatus) { [string]$_.HealthStatus } else { $null }
          sizeBytes = [int64]$_.Size
          freeBytes = [int64]$_.SizeRemaining
          bitLockerStatus = if ($bl) { [string]$bl.VolumeStatus } else { $null }
          bitLockerProtectionStatus = if ($bl) { [string]$bl.ProtectionStatus } else { $null }
          encryptedPercent = if ($bl) { [int]$bl.EncryptionPercentage } else { $null }
        }
      })
    } else {
      try {
        $volumes = @(Get-CimInstance Win32_LogicalDisk -ErrorAction Stop | Where-Object { $_.DeviceID -match '^[A-Za-z]:$' -and $_.DriveType -in @(2, 3, 5) } | Sort-Object DeviceID | Select-Object -First 50 | ForEach-Object {
          $letter = ([string]$_.DeviceID).TrimEnd(':')
          $mount = $letter + ':'
          $bl = $bitLocker[$mount]
          [pscustomobject]@{
            driveLetter = $letter
            label = if ($_.VolumeName) { [string]$_.VolumeName } else { $null }
            fileSystem = if ($_.FileSystem) { [string]$_.FileSystem } else { $null }
            healthStatus = $null
            sizeBytes = [int64]$_.Size
            freeBytes = [int64]$_.FreeSpace
            bitLockerStatus = if ($bl) { [string]$bl.VolumeStatus } else { $null }
            bitLockerProtectionStatus = if ($bl) { [string]$bl.ProtectionStatus } else { $null }
            encryptedPercent = if ($bl) { [int]$bl.EncryptionPercentage } else { $null }
          }
        })
      } catch { $volumes = @() }
    }
    [pscustomobject]@{ supported = $true; bitLockerAvailable = $bitLockerAvailable; volumes = @($volumes) }
  } elseif ($mode -eq 'windowsHotfixes') {
    $hotfixes = @()
    try {
      $hotfixes = @(Get-HotFix -ErrorAction Stop | Sort-Object InstalledOn -Descending | Select-Object -First 100 | ForEach-Object {
        [pscustomobject]@{
          hotfixId = [string]$_.HotFixID
          description = if ($_.Description) { [string]$_.Description } else { $null }
          caption = if ($_.Caption) { [string]$_.Caption } else { $null }
          installedBy = if ($_.InstalledBy) { [string]$_.InstalledBy } else { $null }
          installedOn = Format-DateTimeIso $_.InstalledOn
        }
      })
    } catch {
      try {
        $hotfixes = @(Get-CimInstance Win32_QuickFixEngineering -ErrorAction Stop | Sort-Object InstalledOn -Descending | Select-Object -First 100 | ForEach-Object {
          [pscustomobject]@{
            hotfixId = [string]$_.HotFixID
            description = if ($_.Description) { [string]$_.Description } else { $null }
            caption = if ($_.Caption) { [string]$_.Caption } else { $null }
            installedBy = if ($_.InstalledBy) { [string]$_.InstalledBy } else { $null }
            installedOn = Format-DateTimeIso $_.InstalledOn
          }
        })
      } catch {
        throw 'No se pudieron consultar los hotfixes de Windows'
      }
    }
    [pscustomobject]@{ supported = $true; hotfixes = @($hotfixes) }
  } elseif ($mode -eq 'windowsFirewallPolicy') {
    $profiles = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
      [pscustomobject]@{
        name = [string]$_.Name
        enabled = [bool]$_.Enabled
        defaultInboundAction = [string]$_.DefaultInboundAction
        defaultOutboundAction = [string]$_.DefaultOutboundAction
        logBlocked = [bool]$_.LogBlocked
        logAllowed = [bool]$_.LogAllowed
        logFileName = if ($_.LogFileName) { [string]$_.LogFileName } else { $null }
        logMaxSizeKilobytes = if ($null -ne $_.LogMaxSizeKilobytes) { [int]$_.LogMaxSizeKilobytes } else { $null }
      }
    })
    $ruleRows = @(Get-NetFirewallRule -ErrorAction Stop | Select-Object -First 501)
    $truncated = $ruleRows.Count -gt 500
    $rules = @($ruleRows | Select-Object -First 500 | ForEach-Object {
      [pscustomobject]@{
        name = [string]$_.Name
        displayName = [string]$_.DisplayName
        enabled = [bool]$_.Enabled
        direction = [string]$_.Direction
        action = [string]$_.Action
        profile = [string]$_.Profile
        description = if ($_.Description) { [string]$_.Description } else { $null }
      }
    })
    [pscustomobject]@{ supported = $true; profiles = @($profiles); rules = @($rules); truncated = $truncated }
  } elseif ($mode -eq 'windowsFirewallProfiles') {
    $profiles = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
      $profileKey = switch ([string]$_.Name) {
        'Domain' { 'domain' }
        'Private' { 'private' }
        'Public' { 'public' }
        default { ([string]$_.Name).ToLower() }
      }
      ConvertTo-WindowsFirewallProfileState $profileKey $_
    })
    [pscustomobject]@{ supported = $true; profiles = @($profiles) }
  } elseif ($mode -eq 'windowsFirewallProfileState') {
    $profile = [string]$req.profile
    ConvertTo-WindowsFirewallProfileState $profile (Get-WindowsFirewallProfile $profile)
  } elseif ($mode -eq 'setWindowsFirewallProfileEnabled') {
    $profile = [string]$req.profile
    $enabled = [bool]$req.enabled
    $item = Get-WindowsFirewallProfile $profile
    Set-NetFirewallProfile -Name $item.Name -Enabled $(if ($enabled) { 'True' } else { 'False' }) -ErrorAction Stop
    ConvertTo-WindowsFirewallProfileState $profile (Get-WindowsFirewallProfile $profile)
  } elseif ($mode -eq 'setWindowsFirewallProfileDefaults') {
    $profile = [string]$req.profile
    $inbound = [string]$req.defaultInboundAction
    $outbound = [string]$req.defaultOutboundAction
    if (@('allow', 'block') -notcontains $inbound) { throw 'Acción entrante de firewall no válida' }
    if (@('allow', 'block') -notcontains $outbound) { throw 'Acción saliente de firewall no válida' }
    $item = Get-WindowsFirewallProfile $profile
    Set-NetFirewallProfile -Name $item.Name -DefaultInboundAction $(if ($inbound -eq 'allow') { 'Allow' } else { 'Block' }) -DefaultOutboundAction $(if ($outbound -eq 'allow') { 'Allow' } else { 'Block' }) -ErrorAction Stop
    ConvertTo-WindowsFirewallProfileState $profile (Get-WindowsFirewallProfile $profile)
  } elseif ($mode -eq 'setWindowsFirewallProfileLogging') {
    $profile = [string]$req.profile
    $logBlocked = [bool]$req.logBlocked
    $logAllowed = [bool]$req.logAllowed
    $maxKb = [int]$req.logMaxSizeKilobytes
    if ($maxKb -lt 1 -or $maxKb -gt 32767) { throw 'Tamaño de log de firewall no válido' }
    $item = Get-WindowsFirewallProfile $profile
    Set-NetFirewallProfile -Name $item.Name -LogBlocked $(if ($logBlocked) { 'True' } else { 'False' }) -LogAllowed $(if ($logAllowed) { 'True' } else { 'False' }) -LogMaxSizeKilobytes $maxKb -ErrorAction Stop
    ConvertTo-WindowsFirewallProfileState $profile (Get-WindowsFirewallProfile $profile)
  } elseif ($mode -eq 'windowsNetworkProfiles') {
    $profiles = @(Get-NetConnectionProfile -ErrorAction Stop | Sort-Object InterfaceIndex | Select-Object -First 50 | ForEach-Object {
      ConvertTo-WindowsNetworkProfileState $_
    })
    [pscustomobject]@{ supported = $true; profiles = @($profiles) }
  } elseif ($mode -eq 'windowsNetworkProfileState') {
    $interfaceIndex = [int]$req.interfaceIndex
    $profile = Get-NetConnectionProfile -InterfaceIndex $interfaceIndex -ErrorAction Stop | Select-Object -First 1
    if ($null -eq $profile) { throw 'Perfil de red no encontrado' }
    $state = ConvertTo-WindowsNetworkProfileState $profile
    [pscustomobject]@{ interfaceIndex = $state.interfaceIndex; name = $state.name; interfaceAlias = $state.interfaceAlias; networkCategory = $state.networkCategory }
  } elseif ($mode -eq 'setWindowsNetworkProfileCategory') {
    $interfaceIndex = [int]$req.interfaceIndex
    $category = [string]$req.category
    if (@('private', 'public') -notcontains $category) { throw 'Categoría de red no válida' }
    $profile = Get-NetConnectionProfile -InterfaceIndex $interfaceIndex -ErrorAction Stop | Select-Object -First 1
    if ($null -eq $profile) { throw 'Perfil de red no encontrado' }
    $target = if ($category -eq 'private') { 'Private' } else { 'Public' }
    Set-NetConnectionProfile -InterfaceIndex $interfaceIndex -NetworkCategory $target -ErrorAction Stop
    $verify = Get-NetConnectionProfile -InterfaceIndex $interfaceIndex -ErrorAction Stop | Select-Object -First 1
    if ($null -eq $verify) { throw 'No se pudo verificar el perfil de red' }
    $state = ConvertTo-WindowsNetworkProfileState $verify
    [pscustomobject]@{ interfaceIndex = $state.interfaceIndex; name = $state.name; interfaceAlias = $state.interfaceAlias; networkCategory = $state.networkCategory }
  } elseif ($mode -eq 'windowsDisks') {
    $smartAvailable = $false
    $disks = @()
    $rawDisks = @()
    for ($attempt = 0; $attempt -lt 2 -and $rawDisks.Count -eq 0; $attempt++) {
      if ($attempt -gt 0) { Start-Sleep -Milliseconds 400 }
      try { $rawDisks = @(Get-PhysicalDisk -ErrorAction Stop) } catch { $rawDisks = @() }
    }
    if ($rawDisks.Count -gt 0) {
      $disks = @($rawDisks | Sort-Object DeviceId | Select-Object -First 50 | ForEach-Object {
        $disk = $_
        $counter = $null
        try {
          $counter = Get-StorageReliabilityCounter -PhysicalDisk $disk -ErrorAction Stop | Select-Object -First 1
          if ($null -ne $counter) { $smartAvailable = $true }
        } catch { $counter = $null }
        [pscustomobject]@{
          number = if ($null -ne $disk.DeviceId) { [int]$disk.DeviceId } else { 0 }
          friendlyName = if ($disk.FriendlyName) { [string]$disk.FriendlyName } else { '' }
          serialNumber = if ($disk.SerialNumber) { [string]$disk.SerialNumber } else { $null }
          mediaType = if ($disk.MediaType) { [string]$disk.MediaType } else { $null }
          busType = if ($disk.BusType) { [string]$disk.BusType } else { $null }
          sizeBytes = if ($null -ne $disk.Size) { [int64]$disk.Size } else { $null }
          healthStatus = if ($disk.HealthStatus) { [string]$disk.HealthStatus } else { $null }
          operationalStatus = if ($disk.OperationalStatus) { (@($disk.OperationalStatus) -join ',') } else { $null }
          usage = if ($disk.Usage) { [string]$disk.Usage } else { $null }
          firmwareVersion = if ($disk.FirmwareVersion) { [string]$disk.FirmwareVersion } else { $null }
          temperatureCelsius = if ($null -ne $counter -and $null -ne $counter.Temperature) { [int]$counter.Temperature } else { $null }
          wearPercent = if ($null -ne $counter -and $null -ne $counter.Wear) { [int]$counter.Wear } else { $null }
          powerOnHours = if ($null -ne $counter -and $null -ne $counter.PowerOnHours) { [int64]$counter.PowerOnHours } else { $null }
          readErrorsTotal = if ($null -ne $counter -and $null -ne $counter.ReadErrorsTotal) { [int64]$counter.ReadErrorsTotal } else { $null }
          writeErrorsTotal = if ($null -ne $counter -and $null -ne $counter.WriteErrorsTotal) { [int64]$counter.WriteErrorsTotal } else { $null }
        }
      })
    } else {
      try {
        $disks = @(Get-CimInstance Win32_DiskDrive -ErrorAction Stop | Sort-Object Index | Select-Object -First 50 | ForEach-Object {
          [pscustomobject]@{
            number = if ($null -ne $_.Index) { [int]$_.Index } else { 0 }
            friendlyName = if ($_.Model) { [string]$_.Model } else { '' }
            serialNumber = if ($_.SerialNumber) { [string]$_.SerialNumber } else { $null }
            mediaType = if ($_.MediaType) { [string]$_.MediaType } else { $null }
            busType = if ($_.InterfaceType) { [string]$_.InterfaceType } else { $null }
            sizeBytes = if ($null -ne $_.Size) { [int64]$_.Size } else { $null }
            healthStatus = if ($_.Status) { [string]$_.Status } else { $null }
            operationalStatus = if ($_.Status) { [string]$_.Status } else { $null }
            usage = $null
            firmwareVersion = if ($_.FirmwareRevision) { [string]$_.FirmwareRevision } else { $null }
            temperatureCelsius = $null
            wearPercent = $null
            powerOnHours = $null
            readErrorsTotal = $null
            writeErrorsTotal = $null
          }
        })
      } catch { $disks = @() }
    }
    [pscustomobject]@{ supported = $true; smartAvailable = $smartAvailable; disks = @($disks) }
  } elseif ($mode -eq 'windowsDiskQuotas') {
    $quotasAvailable = $true
    $quotas = @()
    try {
      $rawQuotas = @(Get-CimInstance Win32_DiskQuota -ErrorAction Stop | Select-Object -First 400)
      $seenQuotas = @{}
      $rows = @()
      foreach ($item in $rawQuotas) {
        $limitValue = $null
        $warningValue = $null
        $usedValue = $null
        try { if ($null -ne $item.Limit) { $limitValue = [int64]$item.Limit } } catch {}
        if ($null -eq $limitValue) { try { if ($null -ne $item.QuotaLimit) { $limitValue = [int64]$item.QuotaLimit } } catch {} }
        try { if ($null -ne $item.WarningLimit) { $warningValue = [int64]$item.WarningLimit } } catch {}
        if ($null -eq $warningValue) { try { if ($null -ne $item.QuotaWarningLimit) { $warningValue = [int64]$item.QuotaWarningLimit } } catch {} }
        try { if ($null -ne $item.DiskSpaceUsed) { $usedValue = [int64]$item.DiskSpaceUsed } } catch {}
        if ($null -eq $usedValue) { try { if ($null -ne $item.Usage) { $usedValue = [int64]$item.Usage } } catch {} }

        $volumeName = $null
        $volumeObj = $item.Volume
        if ($null -ne $volumeObj) {
          try {
            if ($volumeObj -is [string]) {
              $volumeName = $volumeObj
            } else {
              foreach ($volumePropName in @('DeviceID', 'DriveLetter', 'Name', 'Caption')) {
                $candidateProp = $volumeObj.PSObject.Properties[$volumePropName]
                if ($null -ne $candidateProp -and $candidateProp.Value) { $volumeName = [string]$candidateProp.Value; break }
              }
              if (-not $volumeName) {
                $rawVolumeText = [string]$volumeObj
                if ($rawVolumeText -and $rawVolumeText -notmatch '^Win32_Volume\s*$') {
                  $deviceMatch = [regex]::Match($rawVolumeText, 'DeviceID="([^"]+)"')
                  $volumeName = if ($deviceMatch.Success) { $deviceMatch.Groups[1].Value } else { $rawVolumeText }
                }
              }
            }
          } catch { $volumeName = [string]$volumeObj }
        }
        if (-not $volumeName) {
          try {
            $quotaVolumeProp = $item.CimInstanceProperties['Volume']
            if ($null -ne $quotaVolumeProp -and $quotaVolumeProp.Value) {
              $rawQuotaValue = $quotaVolumeProp.Value
              if ($rawQuotaValue -is [string]) {
                $deviceMatch = [regex]::Match($rawQuotaValue, 'DeviceID="([^"]+)"')
                $volumeName = if ($deviceMatch.Success) { $deviceMatch.Groups[1].Value } else { $rawQuotaValue }
              } else {
                foreach ($volumePropName in @('DeviceID', 'DriveLetter', 'Name', 'Caption')) {
                  $candidateProp = $rawQuotaValue.PSObject.Properties[$volumePropName]
                  if ($null -ne $candidateProp -and $candidateProp.Value) { $volumeName = [string]$candidateProp.Value; break }
                }
                if (-not $volumeName) {
                  $rawQuotaText = [string]$rawQuotaValue
                  $deviceMatch = [regex]::Match($rawQuotaText, 'DeviceID="([^"]+)"')
                  if ($deviceMatch.Success) { $volumeName = $deviceMatch.Groups[1].Value }
                  elseif ($rawQuotaText -and $rawQuotaText -notmatch '^Win32_Volume\s*$') { $volumeName = $rawQuotaText }
                }
              }
            }
          } catch {}
        }
        if (-not $volumeName) {
          try {
            $associatedVolume = Get-CimAssociatedInstance -InputObject $item -ResultClassName Win32_Volume -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -ne $associatedVolume) {
              if ($associatedVolume.DeviceID) { $volumeName = [string]$associatedVolume.DeviceID }
              elseif ($associatedVolume.DriveLetter) { $volumeName = [string]$associatedVolume.DriveLetter }
              elseif ($associatedVolume.Label) { $volumeName = [string]$associatedVolume.Label }
            }
          } catch {}
        }
        if (-not $volumeName) {
          try { if ($item.Caption) { $volumeName = [string]$item.Caption } } catch {}
        }

        $userName = $null
        $userObj = $item.User
        if ($null -ne $userObj) {
          try {
            $userNameProp = $userObj.PSObject.Properties['Name']
            $userDomainProp = $userObj.PSObject.Properties['Domain']
            if ($null -ne $userNameProp -and $userNameProp.Value) {
              $userName = if ($null -ne $userDomainProp -and $userDomainProp.Value) { ([string]$userDomainProp.Value + '\' + [string]$userNameProp.Value) } else { [string]$userNameProp.Value }
            } else { $userName = [string]$userObj }
          } catch { $userName = [string]$userObj }
        }

        $statusValue = $null
        if ($null -ne $item.Status) { $statusValue = [string]$item.Status }
        elseif ($null -ne $item.QuotaStatus) { $statusValue = [string]$item.QuotaStatus }

        $key = ([string]$volumeName + '|' + [string]$userName + '|' + [string]$usedValue + '|' + [string]$limitValue + '|' + [string]$warningValue + '|' + [string]$statusValue)
        if ($seenQuotas.ContainsKey($key)) { continue }
        $seenQuotas[$key] = $true
        $rows += [pscustomobject]@{
          volume = $volumeName
          user = $userName
          usedBytes = $usedValue
          limitBytes = $limitValue
          warningLimitBytes = $warningValue
          status = $statusValue
        }
      }
      $quotas = @($rows | Sort-Object volume, user | Select-Object -First 200)
    } catch { $quotasAvailable = $false }
    [pscustomobject]@{ supported = $true; quotasAvailable = $quotasAvailable; quotas = @($quotas) }
  } elseif ($mode -eq 'windowsVolumeExtendState' -or $mode -eq 'extendWindowsVolume') {
    $driveLetter = ([string]$req.driveLetter).TrimEnd(':').ToUpper()
    if ($driveLetter -notmatch '^[A-Z]$') { throw 'Letra de volumen no válida' }
    if ($mode -eq 'extendWindowsVolume') {
      $sizeBytes = [int64]$req.sizeBytes
      if ($sizeBytes -le 0) { throw 'Tamaño de volumen no válido' }
      $existing = Get-Partition -DriveLetter $driveLetter -ErrorAction SilentlyContinue | Select-Object -First 1
      if ($null -eq $existing) { throw 'Volumen no encontrado' }
      if ($sizeBytes -le [int64]$existing.Size) { throw 'El tamaño objetivo debe ser mayor que el actual' }
      $supported = Get-PartitionSupportedSize -DriveLetter $driveLetter -ErrorAction Stop
      if ($null -ne $supported.SizeMax -and $sizeBytes -gt [int64]$supported.SizeMax) { throw 'El tamaño objetivo supera el máximo soportado por la partición' }
      Resize-Partition -DriveLetter $driveLetter -Size $sizeBytes -ErrorAction Stop
    }
    $partition = Get-Partition -DriveLetter $driveLetter -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $partition) {
      [pscustomobject]@{ driveLetter = $driveLetter; exists = $false; sizeBytes = $null; maxSupportedBytes = $null; fileSystem = $null; partitionNumber = $null }
    } else {
      $volume = Get-Volume -DriveLetter $driveLetter -ErrorAction SilentlyContinue | Select-Object -First 1
      $maxSupported = $null
      try {
        $supportedSize = Get-PartitionSupportedSize -DriveLetter $driveLetter -ErrorAction Stop
        if ($null -ne $supportedSize.SizeMax) { $maxSupported = [int64]$supportedSize.SizeMax }
      } catch { $maxSupported = $null }
      [pscustomobject]@{
        driveLetter = $driveLetter
        exists = $true
        sizeBytes = if ($null -ne $partition.Size) { [int64]$partition.Size } else { $null }
        maxSupportedBytes = $maxSupported
        fileSystem = if ($volume -and $volume.FileSystem) { [string]$volume.FileSystem } else { $null }
        partitionNumber = if ($null -ne $partition.PartitionNumber) { [int]$partition.PartitionNumber } else { $null }
      }
    }
  } elseif ($mode -eq 'windowsVolumeCreationState' -or $mode -eq 'createWindowsVolume') {
  $driveLetter = ([string]$req.driveLetter).TrimEnd(':').ToUpper()
  if ($driveLetter -notmatch '^[A-Z]$') { throw 'Letra de volumen no válida' }
  $diskNumber = [int]$req.diskNumber
  if ($mode -eq 'createWindowsVolume') {
    $sizeBytes = [int64]$req.sizeBytes
    $fileSystem = [string]$req.fileSystem
    if ($sizeBytes -le 0) { throw 'Tamaño de volumen no válido' }
    if (@('NTFS', 'ReFS') -notcontains $fileSystem) { throw 'Sistema de archivos no permitido' }
    $existing = Get-Volume -DriveLetter $driveLetter -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $existing) { throw 'La letra de unidad ya está en uso' }
    $disk = Get-Disk -Number $diskNumber -ErrorAction Stop
    $diskSizeValue = if ($null -ne $disk.Size) { [int64]$disk.Size } else { 0 }
    $diskAllocatedValue = if ($null -ne $disk.AllocatedSize) { [int64]$disk.AllocatedSize } else { 0 }
    if (($diskSizeValue - $diskAllocatedValue) -lt $sizeBytes) { throw 'Espacio libre insuficiente en el disco' }
    $createdPartition = New-Partition -DiskNumber $diskNumber -Size $sizeBytes -DriveLetter $driveLetter -ErrorAction Stop
    if ($null -eq $createdPartition) { throw 'No se pudo crear la partición' }
    Format-Volume -DriveLetter $driveLetter -FileSystem $fileSystem -Confirm:$false -Force -ErrorAction Stop | Out-Null
  }
  $volume = Get-Volume -DriveLetter $driveLetter -ErrorAction SilentlyContinue | Select-Object -First 1
  $disk = $null
  try { $disk = Get-Disk -Number $diskNumber -ErrorAction Stop } catch { $disk = $null }
  $diskSize = $null
  $diskAllocated = $null
  $diskFree = $null
  $partitionStyle = $null
  if ($disk) {
    if ($null -ne $disk.Size) { $diskSize = [int64]$disk.Size }
    if ($null -ne $disk.AllocatedSize) { $diskAllocated = [int64]$disk.AllocatedSize }
    if ($null -ne $diskSize -and $null -ne $diskAllocated) { $diskFree = $diskSize - $diskAllocated }
    $partitionStyle = if ($disk.PartitionStyle) { [string]$disk.PartitionStyle } else { $null }
  }
  [pscustomobject]@{
    driveLetter = $driveLetter
    volumeExists = ($null -ne $volume)
    volumeSizeBytes = if ($volume -and $null -ne $volume.Size) { [int64]$volume.Size } else { $null }
    fileSystem = if ($volume -and $volume.FileSystem) { [string]$volume.FileSystem } else { $null }
    diskNumber = $diskNumber
    diskExists = ($null -ne $disk)
    diskSizeBytes = $diskSize
    diskAllocatedBytes = $diskAllocated
    diskFreeBytes = $diskFree
    partitionStyle = $partitionStyle
  }
} elseif ($mode -eq 'windowsRestorePointState' -or $mode -eq 'createWindowsRestorePoint') {
  $description = [string]$req.description
  if (-not $description -or $description.Length -lt 3) { throw 'Descripción de punto de restauración no válida' }
  $supported = $null -ne (Get-Command Checkpoint-Computer -ErrorAction SilentlyContinue)
  if ($mode -eq 'createWindowsRestorePoint') {
    if (-not $supported) { throw 'System Restore no está disponible en este servidor' }
    $existing = @(Get-ComputerRestorePoint -ErrorAction SilentlyContinue | Where-Object { [string]$_.Description -eq $description })
    if ($existing.Count -gt 0) { throw 'Ya existe un punto de restauración con esa descripción' }
    Checkpoint-Computer -Description $description -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop
  }
  $point = $null
  if ($supported) {
    try { $point = Get-ComputerRestorePoint -ErrorAction SilentlyContinue | Where-Object { [string]$_.Description -eq $description } | Sort-Object SequenceNumber -Descending | Select-Object -First 1 } catch { $point = $null }
  }
  $createdAt = $null
  if ($point -and $point.CreationTime) {
    try { $createdAt = ([datetime]$point.CreationTime).ToUniversalTime().ToString('o') } catch { $createdAt = [string]$point.CreationTime }
  }
  [pscustomobject]@{
    supported = $supported
    description = $description
    exists = ($null -ne $point)
    sequenceNumber = if ($point -and $null -ne $point.SequenceNumber) { [int]$point.SequenceNumber } else { $null }
    createdAt = $createdAt
  }
} elseif ($mode -eq 'windowsVss') {
    $vssAvailable = $true
    $shadowCopies = @()
    $shadowStorage = @()
    try {
      $shadowCopies = @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop | Sort-Object InstallDate -Descending | Select-Object -First 50 | ForEach-Object {
        $installedAt = $null
        try {
          if ($_.InstallDate) { $installedAt = [Management.ManagementDateTimeConverter]::ToDateTime([string]$_.InstallDate).ToUniversalTime().ToString('o') }
        } catch {
          $installedAt = if ($_.InstallDate) { [string]$_.InstallDate } else { $null }
        }
        [pscustomobject]@{
          id = [string]$_.ID
          volume = if ($_.Volume) { [string]$_.Volume } else { $null }
          deviceObject = if ($_.DeviceObject) { [string]$_.DeviceObject } else { $null }
          installedAt = $installedAt
        }
      })
      $shadowStorage = @(Get-CimInstance Win32_ShadowStorage -ErrorAction Stop | Select-Object -First 50 | ForEach-Object {
        [pscustomobject]@{
          volume = if ($_.Volume) { [string]$_.Volume } else { $null }
          diffVolume = if ($_.DiffVolume) { [string]$_.DiffVolume } else { $null }
          usedBytes = if ($null -ne $_.UsedSpace) { [int64]$_.UsedSpace } else { $null }
          allocatedBytes = if ($null -ne $_.AllocatedSpace) { [int64]$_.AllocatedSpace } else { $null }
          maxBytes = if ($null -ne $_.MaxSpace) { [int64]$_.MaxSpace } else { $null }
        }
      })
    } catch { $vssAvailable = $false }
    [pscustomobject]@{ supported = $true; vssAvailable = $vssAvailable; shadowCopies = @($shadowCopies); shadowStorage = @($shadowStorage) }
  } elseif ($mode -eq 'windowsSessions') {
    $accountByLogon = @{}
    Get-CimInstance Win32_LoggedOnUser -ErrorAction SilentlyContinue | ForEach-Object {
      try {
        $account = $_.Antecedent
        $logon = $_.Dependent
        if ($null -ne $account -and $null -ne $logon) {
          $key = [string]$logon.LogonId
          if ($key -and -not $accountByLogon.ContainsKey($key)) {
            $accountByLogon[$key] = [pscustomobject]@{
              domain = if ($account.Domain) { [string]$account.Domain } else { $null }
              name = if ($account.Name) { [string]$account.Name } else { $null }
            }
          }
        }
      } catch {}
    }
    $sessions = @(Get-CimInstance Win32_LogonSession -ErrorAction Stop | Where-Object { @(2, 10, 11) -contains [int]$_.LogonType } | Sort-Object StartTime -Descending | Select-Object -First 100 | ForEach-Object {
      $logonType = [int]$_.LogonType
      $startedAt = $null
      try { if ($_.StartTime) { $startedAt = ([datetime]$_.StartTime).ToUniversalTime().ToString('o') } } catch {}
      $matched = $accountByLogon[[string]$_.LogonId]
      [pscustomobject]@{
        logonId = [string]$_.LogonId
        logonType = $logonType
        sessionKind = $(if ($logonType -eq 10) { 'rdp' } elseif ($logonType -eq 2) { 'interactive' } elseif ($logonType -eq 11) { 'cached' } else { 'other' })
        username = if ($matched -and $matched.name) { [string]$matched.name } else { $null }
        domain = if ($matched -and $matched.domain) { [string]$matched.domain } else { $null }
        startTime = $startedAt
      }
    })
    [pscustomobject]@{ supported = $true; sessions = @($sessions) }
  } elseif ($mode -eq 'windowsCertificates') {
    $certificates = @()
    foreach ($store in @('Cert:\LocalMachine\My', 'Cert:\LocalMachine\Root', 'Cert:\LocalMachine\CA')) {
      $storeName = $store -replace '^Cert:\\', ''
      $certificates += @(Get-ChildItem -Path $store -ErrorAction SilentlyContinue | Select-Object -First 100 | ForEach-Object {
        [pscustomobject]@{
          store = $storeName
          thumbprint = [string]$_.Thumbprint
          subject = if ($_.Subject) { [string]$_.Subject } else { '' }
          issuer = if ($_.Issuer) { [string]$_.Issuer } else { $null }
          serialNumber = if ($_.SerialNumber) { [string]$_.SerialNumber } else { $null }
          notBefore = if ($_.NotBefore) { $_.NotBefore.ToUniversalTime().ToString('o') } else { $null }
          notAfter = if ($_.NotAfter) { $_.NotAfter.ToUniversalTime().ToString('o') } else { $null }
          daysRemaining = if ($_.NotAfter) { [int][math]::Floor(($_.NotAfter - (Get-Date)).TotalDays) } else { $null }
          hasPrivateKey = [bool]$_.HasPrivateKey
          friendlyName = if ($_.FriendlyName) { [string]$_.FriendlyName } else { $null }
        }
      })
    }
    [pscustomobject]@{ supported = $true; certificates = @($certificates | Select-Object -First 200) }
  } elseif ($mode -eq 'windowsCertificateState') {
    $thumbprint = ([string]$req.thumbprint).ToUpper()
    if ($thumbprint -notmatch '^[0-9A-F]{40}$') { throw 'Huella de certificado no válida' }
    $cert = Get-ChildItem -Path 'Cert:\LocalMachine\My' -ErrorAction SilentlyContinue | Where-Object { ([string]$_.Thumbprint).ToUpper() -eq $thumbprint } | Select-Object -First 1
    if ($null -eq $cert) {
      [pscustomobject]@{ store = 'my'; thumbprint = $thumbprint; exists = $false; subject = $null; notAfter = $null; hasPrivateKey = $false }
    } else {
      [pscustomobject]@{
        store = 'my'
        thumbprint = [string]$cert.Thumbprint
        exists = $true
        subject = if ($cert.Subject) { [string]$cert.Subject } else { $null }
        notAfter = if ($cert.NotAfter) { $cert.NotAfter.ToUniversalTime().ToString('o') } else { $null }
        hasPrivateKey = [bool]$cert.HasPrivateKey
      }
    }
  } elseif ($mode -eq 'importWindowsCertificate') {
    $thumbprint = ([string]$req.thumbprint).ToUpper()
    if ($thumbprint -notmatch '^[0-9A-F]{40}$') { throw 'Huella de certificado no válida' }
    $existing = Get-ChildItem -Path 'Cert:\LocalMachine\My' -ErrorAction SilentlyContinue | Where-Object { ([string]$_.Thumbprint).ToUpper() -eq $thumbprint } | Select-Object -First 1
    if ($null -ne $existing) { throw 'Ya existe un certificado con esa huella en LocalMachine\\My' }
    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ('infraops-cert-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
    $tempFile = Join-Path $tempDir 'certificate.pfx'
    try {
      $bytes = [Convert]::FromBase64String([string]$req.pfxBase64)
      [System.IO.File]::WriteAllBytes($tempFile, $bytes)
      $secure = ConvertTo-SecureString -String ([string]$req.password) -AsPlainText -Force
      $imported = Import-PfxCertificate -FilePath $tempFile -CertStoreLocation 'Cert:\LocalMachine\My' -Password $secure -ErrorAction Stop
      if ($null -eq $imported) { throw 'No se pudo importar el certificado' }
      $importedThumbprint = ([string]$imported.Thumbprint).ToUpper()
      if ($importedThumbprint -ne $thumbprint) {
        Remove-Item -Path ('Cert:\LocalMachine\My\' + $importedThumbprint) -Force -ErrorAction SilentlyContinue
        throw 'La huella del certificado importado no coincide con la esperada'
      }
      $verify = Get-ChildItem -Path 'Cert:\LocalMachine\My' -ErrorAction Stop | Where-Object { ([string]$_.Thumbprint).ToUpper() -eq $thumbprint } | Select-Object -First 1
      if ($null -eq $verify) { throw 'No se pudo verificar el certificado importado' }
      [pscustomobject]@{
        store = 'my'
        thumbprint = [string]$verify.Thumbprint
        exists = $true
        subject = if ($verify.Subject) { [string]$verify.Subject } else { $null }
        notAfter = if ($verify.NotAfter) { $verify.NotAfter.ToUniversalTime().ToString('o') } else { $null }
        hasPrivateKey = [bool]$verify.HasPrivateKey
      }
    } finally {
      Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
  } elseif ($mode -eq 'removeWindowsCertificate') {
    $thumbprint = ([string]$req.thumbprint).ToUpper()
    if ($thumbprint -notmatch '^[0-9A-F]{40}$') { throw 'Huella de certificado no válida' }
    $cert = Get-ChildItem -Path 'Cert:\LocalMachine\My' -ErrorAction SilentlyContinue | Where-Object { ([string]$_.Thumbprint).ToUpper() -eq $thumbprint } | Select-Object -First 1
    if ($null -ne $cert) {
      Remove-Item -Path ('Cert:\LocalMachine\My\' + [string]$cert.Thumbprint) -Force -ErrorAction Stop
    }
    $verify = Get-ChildItem -Path 'Cert:\LocalMachine\My' -ErrorAction SilentlyContinue | Where-Object { ([string]$_.Thumbprint).ToUpper() -eq $thumbprint } | Select-Object -First 1
    if ($null -ne $verify) { throw 'No se pudo verificar la eliminación del certificado' }
    [pscustomobject]@{ store = 'my'; thumbprint = $thumbprint; exists = $false; subject = $null; notAfter = $null; hasPrivateKey = $false }
  } elseif ($mode -eq 'windowsRegistryValue') {
    Read-AllowedRegistrySetting ([string]$req.setting)
  } elseif ($mode -eq 'setWindowsRegistryValue') {
    $setting = [string]$req.setting
    $entry = Get-AllowedRegistrySetting $setting
    if ($req.state.exists) {
      $newValue = [int]$req.state.value
      if ($newValue -ne 0 -and $newValue -ne 1) { throw 'El valor del Registro permitido debe ser 0 o 1' }
      Set-ItemProperty -Path $entry.path -Name $entry.name -Value $newValue -Type DWord -ErrorAction Stop
    } else {
      Remove-ItemProperty -Path $entry.path -Name $entry.name -ErrorAction SilentlyContinue
    }
    Read-AllowedRegistrySetting $setting
  } elseif ($mode -eq 'windowsProcessState') {
    $pidValue = [int]$req.pid
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$pidValue" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $proc) { [pscustomobject]@{ pid = $pidValue; exists = $false; name = $null } }
    else { [pscustomobject]@{ pid = $pidValue; exists = $true; name = [string]$proc.Name } }
  } elseif ($mode -eq 'terminateWindowsProcess') {
    $pidValue = [int]$req.pid
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$pidValue" -ErrorAction Stop | Select-Object -First 1
    if ($null -eq $proc) { throw 'Proceso no encontrado' }
    Stop-Process -Id $pidValue -Force -ErrorAction Stop
    $remaining = Get-CimInstance Win32_Process -Filter "ProcessId=$pidValue" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $remaining) { [pscustomobject]@{ pid = $pidValue; exists = $false; name = $null } }
    else { [pscustomobject]@{ pid = $pidValue; exists = $true; name = [string]$remaining.Name } }
  } elseif ($mode -eq 'firewallRuleState') {
    $ruleName = [string]$req.ruleName
    $rules = @(Get-NetFirewallRule -DisplayName $ruleName -ErrorAction Stop)
    if ($rules.Count -eq 0) { throw 'Regla de firewall no encontrada' }
    if ($rules.Count -gt 1) { throw 'El nombre de la regla de firewall es ambiguo' }
    $rule = $rules[0]
    [pscustomobject]@{
      name = [string]$rule.DisplayName
      enabled = ([string]$rule.Enabled -eq 'True')
      profile = [string]$rule.Profile
      direction = [string]$rule.Direction
      action = [string]$rule.Action
    }
  } elseif ($mode -eq 'setFirewallRule') {
    $ruleName = [string]$req.ruleName
    $enabled = [bool]$req.enabled
    $rules = @(Get-NetFirewallRule -DisplayName $ruleName -ErrorAction Stop)
    if ($rules.Count -eq 0) { throw 'Regla de firewall no encontrada' }
    if ($rules.Count -gt 1) { throw 'El nombre de la regla de firewall es ambiguo' }
    Set-NetFirewallRule -InputObject $rules[0] -Enabled $(if ($enabled) { 'True' } else { 'False' }) -ErrorAction Stop
    $verify = Get-NetFirewallRule -InputObject $rules[0]
    [pscustomobject]@{ name = [string]$verify.DisplayName; enabled = ([string]$verify.Enabled -eq 'True') }
  } elseif ($mode -eq 'scheduledTaskState' -or $mode -eq 'scheduledTaskRunState') {
    $taskName = [string]$req.taskName
    $taskPath = [string]$req.taskPath
    $tasks = @(Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction Stop)
    if ($tasks.Count -eq 0) { throw 'Tarea programada no encontrada' }
    if ($tasks.Count -gt 1) { throw 'La tarea programada es ambigua' }
    $task = $tasks[0]
    [pscustomobject]@{
      taskName = [string]$task.TaskName
      taskPath = [string]$task.TaskPath
      state = [string]$task.State
      enabled = ([string]$task.State -ne 'Disabled')
    }
  } elseif ($mode -eq 'setScheduledTask') {
    $taskName = [string]$req.taskName
    $taskPath = [string]$req.taskPath
    $enabled = [bool]$req.enabled
    $tasks = @(Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction Stop)
    if ($tasks.Count -eq 0) { throw 'Tarea programada no encontrada' }
    if ($tasks.Count -gt 1) { throw 'La tarea programada es ambigua' }
    if ($enabled) { Enable-ScheduledTask -InputObject $tasks[0] -ErrorAction Stop | Out-Null }
    else { Disable-ScheduledTask -InputObject $tasks[0] -ErrorAction Stop | Out-Null }
    $verify = Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction Stop | Select-Object -First 1
    [pscustomobject]@{
      taskName = [string]$verify.TaskName
      taskPath = [string]$verify.TaskPath
      state = [string]$verify.State
      enabled = ([string]$verify.State -ne 'Disabled')
    }
  } elseif ($mode -eq 'scheduledTaskSnapshot') {
    $taskName = [string]$req.taskName
    $taskPath = [string]$req.taskPath
    $tasks = @(Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction SilentlyContinue)
    if ($tasks.Count -gt 1) { throw 'La tarea programada es ambigua' }
    if ($tasks.Count -eq 0) {
      [pscustomobject]@{ exists = $false; xml = $null }
    } else {
      $xml = Export-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction Stop
      [pscustomobject]@{ exists = $true; xml = [string]$xml }
    }
  } elseif ($mode -eq 'registerScheduledTask') {
    $taskName = [string]$req.taskName
    $taskPath = [string]$req.taskPath
    $force = [bool]$req.force
    $existing = @(Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction SilentlyContinue)
    if ($existing.Count -gt 1) { throw 'La tarea programada es ambigua' }
    if (-not $force -and $existing.Count -gt 0) { throw 'La tarea programada ya existe' }
    $actionParams = @{ Execute = [string]$req.program }
    if ($req.arguments) { $actionParams['Argument'] = [string]$req.arguments }
    $action = New-ScheduledTaskAction @actionParams -ErrorAction Stop
    $triggerType = [string]$req.triggerType
    if ($triggerType -eq 'startup') {
      $trigger = New-ScheduledTaskTrigger -AtStartup
    } elseif ($triggerType -eq 'daily') {
      $time = [string]$req.startTime
      $parts = $time.Split(':')
      $next = (Get-Date).Date.AddHours([int]$parts[0]).AddMinutes([int]$parts[1])
      if ($next -le (Get-Date)) { $next = $next.AddDays(1) }
      $trigger = New-ScheduledTaskTrigger -Daily -At $next
    } else { throw 'Trigger de tarea no vǭlido' }
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $params = @{ TaskName = $taskName; TaskPath = $taskPath; Action = $action; Trigger = $trigger; Principal = $principal; ErrorAction = 'Stop' }
    if ($force) { $params['Force'] = $true }
    Register-ScheduledTask @params | Out-Null
    $verify = @(Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction Stop)
    if ($verify.Count -ne 1) { throw 'No se pudo verificar la tarea programada registrada' }
    [pscustomobject]@{ taskName = [string]$verify[0].TaskName; taskPath = [string]$verify[0].TaskPath; state = [string]$verify[0].State; enabled = ([string]$verify[0].State -ne 'Disabled') }
  } elseif ($mode -eq 'unregisterScheduledTask') {
    $taskName = [string]$req.taskName
    $taskPath = [string]$req.taskPath
    $tasks = @(Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction Stop)
    if ($tasks.Count -eq 0) { throw 'Tarea programada no encontrada' }
    if ($tasks.Count -gt 1) { throw 'La tarea programada es ambigua' }
    Unregister-ScheduledTask -TaskName $taskName -TaskPath $taskPath -Confirm:$false -ErrorAction Stop
  } elseif ($mode -eq 'restoreScheduledTask') {
    $taskName = [string]$req.taskName
    $taskPath = [string]$req.taskPath
    $xml = [string]$req.xml
    if (-not $xml) { throw 'XML de tarea programada no vǭlido' }
    Register-ScheduledTask -TaskName $taskName -TaskPath $taskPath -Xml $xml -Force -ErrorAction Stop | Out-Null
    $verify = @(Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction Stop)
    if ($verify.Count -ne 1) { throw 'No se pudo verificar la tarea programada restaurada' }
    [pscustomobject]@{ taskName = [string]$verify[0].TaskName; taskPath = [string]$verify[0].TaskPath; state = [string]$verify[0].State; enabled = ([string]$verify[0].State -ne 'Disabled') }
  } elseif ($mode -eq 'runScheduledTask') {
    $taskName = [string]$req.taskName
    $taskPath = [string]$req.taskPath
    $tasks = @(Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction Stop)
    if ($tasks.Count -eq 0) { throw 'Tarea programada no encontrada' }
    if ($tasks.Count -gt 1) { throw 'La tarea programada es ambigua' }
    if ([string]$tasks[0].State -eq 'Disabled') { throw 'La tarea programada está deshabilitada' }
    Start-ScheduledTask -InputObject $tasks[0] -ErrorAction Stop
    $verify = Get-ScheduledTask -TaskName $taskName -TaskPath $taskPath -ErrorAction Stop | Select-Object -First 1
    [pscustomobject]@{
      taskName = [string]$verify.TaskName
      taskPath = [string]$verify.TaskPath
      state = [string]$verify.State
      enabled = ([string]$verify.State -ne 'Disabled')
    }
  }
}
if ($null -ne $out) {
  foreach ($item in @($out)) {
    if ($null -ne $item -and $null -ne $item.PSObject) {
      foreach ($metaName in @('PSComputerName', 'PSShowComputerName', 'RunspaceId')) {
        if ($null -ne $item.PSObject.Properties[$metaName]) { $item.PSObject.Properties.Remove($metaName) }
      }
    }
  }
}
if ($null -eq $out) {
  'null'
} elseif ($p.mode -in @('services', 'ports', 'processes', 'diskUsage', 'listShares', 'listCertificates', 'listPackages', 'pendingUpdates', 'listFirewallRules', 'listScheduledTasks', 'listConnections')) {
  ConvertTo-Json -InputObject @($out | Where-Object { $null -ne $_ }) -Compress -Depth 6
} else {
  ConvertTo-Json -InputObject $out -Compress -Depth 6
}
`;

function runPowerShell(server: ServerRecord, credentials: ServerCredentials, mode: WinRmMode, extra: Record<string, unknown> = {}): Promise<unknown> {
  if (!credentials.password) return Promise.reject(new Error("WinRM requiere una contraseña de cuenta de servicio"));
  const payload = JSON.stringify({
    host: server.host,
    port: server.port,
    username: credentials.username,
    password: credentials.password,
    mode,
    request: extra,
  });
  let scriptDir: string;
  let scriptFile: string;
  try {
    // El script completo supera el límite de línea de comandos de Windows si se pasa
    // con -EncodedCommand; se ejecuta desde un archivo temporal corto.
    scriptDir = mkdtempSync(join(tmpdir(), "infraops-winrm-"));
    scriptFile = join(scriptDir, "winrm.ps1");
    writeFileSync(scriptFile, "\uFEFF" + powershell, { encoding: "utf8", mode: 0o600 });
  } catch (error) {
    return Promise.reject(error instanceof Error ? error : new Error("No se pudo preparar el script WinRM"));
  }
  return new Promise((resolve, reject) => {
    let cleaned = false;
    const cleanup = () => {
      if (cleaned) return;
      cleaned = true;
      try { rmSync(scriptDir, { recursive: true, force: true }); } catch { /* el archivo temporal se limpia al salir */ }
    };
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(config.powershellBin, [
        "-NoLogo", "-NoProfile", "-NonInteractive",
        ...(process.platform === "win32" ? ["-ExecutionPolicy", "Bypass"] : []),
        "-File", scriptFile,
      ], {
        windowsHide: true,
        env: { ...process.env, INFRAOPS_WINRM_PAYLOAD: payload },
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (error) {
      cleanup();
      reject(error);
      return;
    }
    let stdout = "";
    let stderr = "";
    let outputBytes = 0;
    let settled = false;
    const finish = (error: Error | null, value?: unknown) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      if (error) reject(error);
      else resolve(value);
    };
    const commandTimeoutMs = mode === "installWindowsUpdates" || mode === "installWindowsUpdatesByCategory" ? 900_000 : 45_000;
    const timeout = setTimeout(() => {
      child.kill();
      finish(new Error("La conexión WinRM excedió el tiempo límite"));
    }, commandTimeoutMs);
    const acceptOutput = (chunk: Buffer, target: "stdout" | "stderr"): boolean => {
      outputBytes += chunk.length;
      if (outputBytes > MAX_WINRM_OUTPUT_BYTES) {
        child.kill();
        finish(new Error("La respuesta WinRM superó el tamaño permitido"));
        return false;
      }
      if (target === "stdout") stdout += chunk.toString("utf8");
      else stderr += chunk.toString("utf8");
      return true;
    };
    child.stdout?.on("data", (chunk: Buffer) => { acceptOutput(chunk, "stdout"); });
    child.stderr?.on("data", (chunk: Buffer) => { acceptOutput(chunk, "stderr"); });
    child.on("error", (error) => {
      finish(error);
      cleanup();
    });
    child.on("close", (code) => {
      if (!settled) {
        if (code !== 0) finish(new Error(stderr.slice(0, 500) || "Falló la conexión WinRM sobre TLS"));
        else {
          try { finish(null, JSON.parse(stdout.trim()) as unknown); }
          catch { finish(new Error("WinRM devolvió una respuesta no válida")); }
        }
      }
      cleanup();
    });
  });
}

/** Acepta true directo o serializado (bool, "true", `[true]` o `{ value: true }`). */
function isConfirmedTrue(value: unknown): boolean {
  if (value === true) return true;
  if (typeof value === "string") return value.trim().toLowerCase() === "true";
  if (Array.isArray(value)) return value.some(isConfirmedTrue);
  if (value && typeof value === "object" && "value" in value) {
    return isConfirmedTrue((value as { value?: unknown }).value);
  }
  return false;
}

function asArray<T>(value: unknown): T[] {
  if (Array.isArray(value)) return value as T[];
  return value === null || value === undefined ? [] : [value as T];
}

function asObject<T>(value: unknown, fallback: T): T {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as T : fallback;
}

export class WinRmConnector implements ServerConnector, ServerDiagnosticsConnector, ServerFilesConnector, ServerInventoryConnector, WindowsServiceConnector, WindowsFirewallConnector, WindowsScheduledTaskConnector, WindowsIisConnector, WindowsIdentityConnector, WindowsProcessConnector, WindowsUpdateConnector, WindowsPowerConnector, WindowsRegistryConnector, WindowsStorageConnector, WindowsCertificateConnector, WindowsRestorePointConnector, WindowsApprovedPowerShellConnector {
  readonly capabilities: readonly ConnectorCapability[] = ["diagnostics", "files", "inventory", "windows.service", "windows.firewall", "windows.scheduled_task", "windows.iis", "windows.identity", "windows.process", "windows.update", "windows.power", "windows.registry", "windows.storage", "windows.certificate", "windows.vss", "windows.approved_powershell"];

  constructor(private readonly run: PowerShellRunner = (server, credentials, mode, extra) => runPowerShell(server, credentials, mode, extra)) {}

  async checkConnection(server: ServerRecord, credentials: ServerCredentials): Promise<void> {
    const result = await this.run(server, credentials, "connection");
    if (!isConfirmedTrue(result)) {
      throw new Error(`WinRM no confirmó la conexión (respuesta: ${JSON.stringify(result).slice(0, 200)})`);
    }
  }

  health(server: ServerRecord, credentials: ServerCredentials): Promise<HealthSnapshot> {
    return this.run(server, credentials, "health") as Promise<HealthSnapshot>;
  }

  async listServices(server: ServerRecord, credentials: ServerCredentials): Promise<ServiceInfo[]> {
    return asArray<ServiceInfo>(await this.run(server, credentials, "services"));
  }

  changeService(server: ServerRecord, credentials: ServerCredentials, serviceName: string, action: ServiceAction): Promise<string> {
    return this.run(server, credentials, "service-action", { serviceName, action }) as Promise<string>;
  }

  private validateOperationName(value: string, label: string): void {
    if (!value || value.length > 200 || /[\u0000-\u001f\u007f*?]/.test(value)) throw new Error(`${label} no es válido`);
  }

  private validateWindowsProcessPid(pid: number): void {
    if (!Number.isInteger(pid) || pid < 1 || pid > 2147483647) throw new Error("El PID del proceso no es válido");
  }

  private validateWindowsProcessName(processName: string): void {
    if (!/^[A-Za-z0-9_.() -]{1,260}$/.test(processName) || /[\u0000-\u001f\u007f*?]/.test(processName) || isProtectedWindowsProcess(processName)) {
      throw new Error("El nombre del proceso no es válido");
    }
  }

  private normalizeWindowsProcessState(result: Record<string, unknown>, pid: number): WindowsProcessState {
    return {
      pid,
      exists: result.exists === true || String(result.exists).toLowerCase() === "true",
      name: result.name === null || result.name === undefined || result.name === "" ? null : String(result.name),
    };
  }

  async getWindowsProcessState(server: ServerRecord, credentials: ServerCredentials, pid: number): Promise<WindowsProcessState> {
    this.validateWindowsProcessPid(pid);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsProcessState", { pid }), {});
    return this.normalizeWindowsProcessState(result, pid);
  }

  async terminateWindowsProcess(server: ServerRecord, credentials: ServerCredentials, pid: number, expectedName: string): Promise<WindowsProcessState> {
    this.validateWindowsProcessPid(pid);
    this.validateWindowsProcessName(expectedName);
    const current = await this.getWindowsProcessState(server, credentials, pid);
    if (!current.exists) throw new Error("El proceso no existe");
    if (!current.name || current.name.toLowerCase() !== expectedName.toLowerCase()) throw new Error("El PID no corresponde al proceso indicado");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "terminateWindowsProcess", { pid }), {});
    return this.normalizeWindowsProcessState(result, pid);
  }

  private normalizeWindowsUpdateKbs(kbArticleIds: string[]): string[] {
    if (!Array.isArray(kbArticleIds) || kbArticleIds.length < 1 || kbArticleIds.length > 10) throw new Error("Indica entre 1 y 10 actualizaciones KB");
    const normalized: string[] = [];
    for (const value of kbArticleIds) {
      if (typeof value !== "string" || !/^KB\d{5,8}$/i.test(value.trim())) throw new Error("El identificador de actualización KB no es válido");
      const kb = value.trim().toUpperCase();
      if (normalized.includes(kb)) throw new Error("No repitas identificadores KB");
      normalized.push(kb);
    }
    return normalized;
  }

  async getWindowsUpdateStatus(server: ServerRecord, credentials: ServerCredentials, kbArticleIds: string[]): Promise<WindowsUpdateStatus> {
    const kbs = this.normalizeWindowsUpdateKbs(kbArticleIds);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsUpdateStatus", { kbArticleIds: kbs }), {});
    const rawUpdates = Array.isArray(result.updates) ? result.updates : [];
    const updates: WindowsUpdateStatusEntry[] = kbs.map((kb) => {
      const found = rawUpdates.map((item) => asObject<Record<string, unknown>>(item, {})).find((item) => String(item.kb ?? "").toUpperCase() === kb);
      return {
        kb,
        title: found?.title === null || found?.title === undefined || found?.title === "" ? null : String(found.title),
        pending: found?.pending === true || String(found?.pending).toLowerCase() === "true",
        installed: found?.installed === true || String(found?.installed).toLowerCase() === "true",
      };
    });
    return { updates };
  }

  async installWindowsUpdates(server: ServerRecord, credentials: ServerCredentials, kbArticleIds: string[]): Promise<WindowsUpdateInstallResult> {
    const kbs = this.normalizeWindowsUpdateKbs(kbArticleIds);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "installWindowsUpdates", { kbArticleIds: kbs }), {});
    return {
      installed: Array.isArray(result.installed) ? result.installed.map(String).slice(0, 10) : [],
      rebootRequired: result.rebootRequired === true || String(result.rebootRequired).toLowerCase() === "true",
    };
  }

  private normalizeWindowsUpdateSeverity(value: unknown): WindowsUpdateSeverity {
    const text = String(value ?? "").toLowerCase();
    if (text === "critical" || text === "important" || text === "moderate" || text === "low") return text;
    return "unspecified";
  }

  async getWindowsUpdateCompliance(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsUpdateCompliance> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsUpdateCompliance"), {});
    const toText = (value: unknown, maxLength = 300): string | null => value === null || value === undefined || value === "" ? null : String(value).slice(0, maxLength);
    const toBool = (value: unknown): boolean => value === true || String(value).toLowerCase() === "true";
    const toSize = (value: unknown): number | null => {
      if (value === null || value === undefined || value === "") return null;
      const numeric = Number(value);
      return Number.isFinite(numeric) && numeric >= 0 ? Math.round(numeric) : null;
    };
    const pending: WindowsUpdateComplianceUpdate[] = (Array.isArray(result.pending) ? result.pending : []).slice(0, 100).map((item) => {
      const update = asObject<Record<string, unknown>>(item, {});
      return {
        kb: toText(update.kb, 32),
        title: String(update.title ?? "").slice(0, 300),
        categories: (Array.isArray(update.categories) ? update.categories : []).slice(0, 20).map((entry) => String(entry).slice(0, 200)).filter((entry) => entry.length > 0),
        categoryIds: (Array.isArray(update.categoryIds) ? update.categoryIds : []).slice(0, 20).map((entry) => String(entry).slice(0, 80)).filter((entry) => entry.length > 0),
        severity: toText(update.severity, 64),
        severityKey: this.normalizeWindowsUpdateSeverity(update.severityKey),
        requiresReboot: toBool(update.requiresReboot),
        isDownloaded: toBool(update.isDownloaded),
        eulaAccepted: toBool(update.eulaAccepted),
        sizeBytes: toSize(update.sizeBytes),
      };
    }).filter((update) => update.title.length > 0 || update.kb !== null);
    const history: WindowsUpdateHistoryEntry[] = (Array.isArray(result.history) ? result.history : []).slice(0, 20).map((item) => {
      const entry = asObject<Record<string, unknown>>(item, {});
      return {
        title: String(entry.title ?? "").slice(0, 300),
        date: toText(entry.date, 64),
        operation: toText(entry.operation, 32),
        resultCode: toText(entry.resultCode, 32),
        kb: toText(entry.kb, 32),
      };
    });
    return {
      supported: result.supported === true || String(result.supported).toLowerCase() === "true",
      pending,
      history,
      rebootRequired: toBool(result.rebootRequired),
      truncated: toBool(result.truncated),
      lastSearchAt: toText(result.lastSearchAt, 64),
    };
  }

  async installWindowsUpdatesByCategory(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { category: WindowsUpdateCategoryKey; maxUpdates: number },
  ): Promise<WindowsUpdateInstallResult> {
    if (input.category !== "security" && input.category !== "critical" && input.category !== "definition") {
      throw new Error("La categoría de actualizaciones no es válida");
    }
    if (!Number.isInteger(input.maxUpdates) || input.maxUpdates < 1 || input.maxUpdates > 20) {
      throw new Error("El máximo de actualizaciones debe estar entre 1 y 20");
    }
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "installWindowsUpdatesByCategory", {
      category: input.category,
      maxUpdates: input.maxUpdates,
    }), {});
    return {
      installed: Array.isArray(result.installed) ? result.installed.map(String).slice(0, 100) : [],
      rebootRequired: result.rebootRequired === true || String(result.rebootRequired).toLowerCase() === "true",
    };
  }

  private normalizeScheduledPowerState(result: Record<string, unknown>): ScheduledWindowsPowerState {
    const scheduled = result.scheduled === true || String(result.scheduled).toLowerCase() === "true";
    const rawAction = String(result.action ?? "");
    const action = rawAction === "restart" || rawAction === "shutdown" ? rawAction : null;
    const scheduledAt = result.scheduledAt === null || result.scheduledAt === undefined || result.scheduledAt === ""
      ? null
      : String(result.scheduledAt);
    return { scheduled, action: scheduled ? action : null, scheduledAt: scheduled ? scheduledAt : null };
  }

  private validatePowerAction(action: string): asserts action is WindowsPowerAction {
    if (action !== "restart" && action !== "shutdown") throw new Error("La acción de energía no es válida");
  }

  private validatePowerDelay(delaySeconds: number): void {
    if (!Number.isInteger(delaySeconds) || delaySeconds < 30 || delaySeconds > 3600) {
      throw new Error("El aviso de energía debe estar entre 30 y 3600 segundos");
    }
  }

  async getScheduledPowerAction(server: ServerRecord, credentials: ServerCredentials): Promise<ScheduledWindowsPowerState> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "scheduledPowerAction"), {});
    return this.normalizeScheduledPowerState(result);
  }

  async schedulePowerAction(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { action: WindowsPowerAction; delaySeconds: number },
  ): Promise<ScheduledWindowsPowerState> {
    this.validatePowerAction(input.action);
    this.validatePowerDelay(input.delaySeconds);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "schedulePowerAction", {
      action: input.action,
      delaySeconds: input.delaySeconds,
    }), {});
    const state = this.normalizeScheduledPowerState(result);
    if (!state.scheduled || state.action !== input.action) {
      throw new Error("Windows no confirmó la programación de la acción de energía");
    }
    return state;
  }

  async cancelScheduledPowerAction(server: ServerRecord, credentials: ServerCredentials): Promise<ScheduledWindowsPowerState> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "cancelScheduledPowerAction"), {});
    const state = this.normalizeScheduledPowerState(result);
    if (state.scheduled) throw new Error("Windows no confirmó la cancelación de la acción de energía");
    return state;
  }

  private validateRegistrySetting(setting: string): asserts setting is WindowsRegistrySetting {
    if (setting !== "clear_pagefile_at_shutdown" && setting !== "limit_blank_password_use" && setting !== "restrict_null_session_access") {
      throw new Error("La configuración del Registro no está permitida");
    }
  }

  private normalizeRegistryState(result: Record<string, unknown>, setting: WindowsRegistrySetting): WindowsRegistryValueState {
    const exists = result.exists === true || String(result.exists).toLowerCase() === "true";
    const numeric = Number(result.value);
    const value = exists && Number.isInteger(numeric) && (numeric === 0 || numeric === 1) ? numeric : null;
    return { setting, exists, value };
  }

  async getWindowsRegistryValue(server: ServerRecord, credentials: ServerCredentials, setting: WindowsRegistrySetting): Promise<WindowsRegistryValueState> {
    this.validateRegistrySetting(setting);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsRegistryValue", { setting }), {});
    return this.normalizeRegistryState(result, setting);
  }

  async setWindowsRegistryValue(
    server: ServerRecord,
    credentials: ServerCredentials,
    setting: WindowsRegistrySetting,
    state: { exists: boolean; value: number | null },
  ): Promise<WindowsRegistryValueState> {
    this.validateRegistrySetting(setting);
    if (state.exists && (state.value !== 0 && state.value !== 1)) {
      throw new Error("El valor del Registro permitido debe ser 0 o 1");
    }
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsRegistryValue", {
      setting,
      state: { exists: state.exists === true, value: state.exists ? state.value : null },
    }), {});
    return this.normalizeRegistryState(result, setting);
  }

  private validateWindowsServiceName(serviceName: string): void {
    if (!/^[A-Za-z0-9_.@$() -]{1,200}$/.test(serviceName) || isProtectedWindowsService(serviceName)) {
      throw new Error("El nombre del servicio de Windows no es válido");
    }
  }

  private normalizeWindowsServiceState(result: Record<string, unknown>, serviceName: string): WindowsServiceState {
    const status = String(result.status ?? "unknown").toLowerCase();
    const rawMode = String(result.startMode ?? "unknown").toLowerCase();
    const startMode = rawMode === "auto" ? "automatic" : rawMode;
    return { serviceName: String(result.serviceName ?? serviceName), status, startMode };
  }

  async getWindowsServiceState(server: ServerRecord, credentials: ServerCredentials, serviceName: string): Promise<WindowsServiceState> {
    this.validateWindowsServiceName(serviceName);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsServiceState", { serviceName }), {});
    return this.normalizeWindowsServiceState(result, serviceName);
  }

  async setWindowsServiceState(server: ServerRecord, credentials: ServerCredentials, serviceName: string, action: WindowsServiceAction): Promise<WindowsServiceState> {
    this.validateWindowsServiceName(serviceName);
    if (!["start", "stop", "restart"].includes(action)) throw new Error("La acción del servicio no es válida");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsServiceControl", { serviceName, action }), {});
    return this.normalizeWindowsServiceState(result, serviceName);
  }

  async setWindowsServiceStartupType(server: ServerRecord, credentials: ServerCredentials, serviceName: string, startupType: WindowsServiceStartupType): Promise<WindowsServiceState> {
    this.validateWindowsServiceName(serviceName);
    if (!["automatic", "manual", "disabled"].includes(startupType)) throw new Error("El tipo de inicio del servicio no es válido");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsServiceStartupType", { serviceName, startupType }), {});
    return this.normalizeWindowsServiceState(result, serviceName);
  }

  async firewallRuleExists(server: ServerRecord, credentials: ServerCredentials, ruleName: string): Promise<{ exists: boolean; count: number }> {
    this.validateOperationName(ruleName, "El nombre de la regla de firewall");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "firewallRuleExists", { ruleName }), {});
    const count = Number(result.count ?? (result.exists ? 1 : 0));
    return { exists: count > 0 || result.exists === true, count: Number.isFinite(count) ? count : 0 };
  }

  async getFirewallRuleSnapshot(server: ServerRecord, credentials: ServerCredentials, ruleName: string): Promise<FirewallRuleSnapshot> {
    this.validateOperationName(ruleName, "El nombre de la regla de firewall");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "firewallRuleSnapshot", { ruleName }), {});
    const optionalText = (key: string) => result[key] === null || result[key] === undefined ? null : String(result[key]);
    return {
      name: String(result.name ?? ruleName),
      enabled: result.enabled === true || String(result.enabled).toLowerCase() === "true",
      direction: optionalText("direction"),
      action: optionalText("action"),
      profile: optionalText("profile"),
      protocol: optionalText("protocol"),
      localPort: optionalText("localPort"),
      remoteAddress: optionalText("remoteAddress"),
      program: optionalText("program"),
      service: optionalText("service"),
      description: optionalText("description"),
    };
  }

  async restoreFirewallRule(server: ServerRecord, credentials: ServerCredentials, snapshot: FirewallRuleSnapshot): Promise<FirewallRuleState> {
    if (!snapshot || typeof snapshot !== "object" || typeof snapshot.name !== "string" || !snapshot.direction || !snapshot.action) {
      throw new Error("El snapshot de la regla de firewall no es válido");
    }
    this.validateOperationName(snapshot.name, "El nombre de la regla de firewall");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "restoreFirewallRule", { snapshot }), {});
    return {
      name: String(result.name ?? snapshot.name),
      enabled: result.enabled === true || String(result.enabled).toLowerCase() === "true",
      profile: result.profile === null || result.profile === undefined ? snapshot.profile : String(result.profile),
      direction: result.direction === null || result.direction === undefined ? snapshot.direction : String(result.direction),
      action: result.action === null || result.action === undefined ? snapshot.action : String(result.action),
    };
  }

  async createFirewallRule(server: ServerRecord, credentials: ServerCredentials, input: FirewallRuleCreateRequest): Promise<FirewallRuleState> {
    this.validateOperationName(input.ruleName, "El nombre de la regla de firewall");
    if (!["inbound", "outbound"].includes(input.direction)) throw new Error("La dirección de la regla no es válida");
    if (!["allow", "block"].includes(input.action)) throw new Error("La acción de la regla no es válida");
    if (!["tcp", "udp", "icmpv4"].includes(input.protocol)) throw new Error("El protocolo de la regla no es válido");
    if (!["any", "domain", "private", "public"].includes(input.profile)) throw new Error("El perfil de la regla no es válido");
    if (input.localPort !== undefined) {
      const port = Number(input.localPort);
      if (!/^\d{1,5}$/.test(input.localPort) || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error("El puerto local no es válido");
      if (input.protocol === "icmpv4") throw new Error("ICMPv4 no usa puerto local");
    }
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "createFirewallRule", {
      ruleName: input.ruleName,
      direction: input.direction,
      action: input.action,
      protocol: input.protocol,
      ...(input.localPort !== undefined ? { localPort: input.localPort } : {}),
      profile: input.profile,
    }), {});
    return {
      name: String(result.name ?? input.ruleName),
      enabled: result.enabled === true || String(result.enabled).toLowerCase() === "true",
      profile: result.profile === null || result.profile === undefined ? String(input.profile) : String(result.profile),
      direction: result.direction === null || result.direction === undefined ? String(input.direction) : String(result.direction),
      action: result.action === null || result.action === undefined ? String(input.action) : String(result.action),
    };
  }

  async updateFirewallRule(server: ServerRecord, credentials: ServerCredentials, ruleName: string, changes: FirewallRuleUpdateRequest): Promise<FirewallRuleState> {
    this.validateOperationName(ruleName, "El nombre de la regla de firewall");
    if (changes.action === undefined && changes.profile === undefined) throw new Error("Indica al menos un cambio de la regla de firewall");
    if (changes.action !== undefined && changes.action !== "allow" && changes.action !== "block") throw new Error("La acción de la regla no es válida");
    if (changes.profile !== undefined && !["any", "domain", "private", "public"].includes(changes.profile)) throw new Error("El perfil de la regla no es válido");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "updateFirewallRule", {
      ruleName,
      ...(changes.action !== undefined ? { action: changes.action } : {}),
      ...(changes.profile !== undefined ? { profile: changes.profile } : {}),
    }), {});
    return {
      name: String(result.name ?? ruleName),
      enabled: result.enabled === true || String(result.enabled).toLowerCase() === "true",
      profile: result.profile === null || result.profile === undefined ? null : String(result.profile),
      direction: result.direction === null || result.direction === undefined ? null : String(result.direction),
      action: result.action === null || result.action === undefined ? null : String(result.action),
    };
  }

  async deleteFirewallRule(server: ServerRecord, credentials: ServerCredentials, ruleName: string): Promise<void> {
    this.validateOperationName(ruleName, "El nombre de la regla de firewall");
    await this.run(server, credentials, "deleteFirewallRule", { ruleName });
  }

  private validateWindowsLocalUserName(userName: string): void {
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(userName) || isProtectedWindowsLocalUser(userName)) {
      throw new Error("El usuario local de Windows no es válido");
    }
  }

  private validateIisResourceName(name: string, label: string): void {
    if (!/^[A-Za-z0-9_.() -]{1,200}$/.test(name) || /[\u0000-\u001f\u007f*?]/.test(name)) {
      throw new Error(`${label} no es válido`);
    }
  }

  private validateIisState(state: IisResourceState): void {
    if (state !== "started" && state !== "stopped") throw new Error("El estado del recurso IIS no es válido");
  }

  async getIisSiteState(server: ServerRecord, credentials: ServerCredentials, siteName: string): Promise<IisSiteState> {
    this.validateIisResourceName(siteName, "El nombre del sitio IIS");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "iisSiteState", { siteName }), {});
    return { siteName: String(result.siteName ?? siteName), state: String(result.state ?? "unknown").toLowerCase() };
  }

  async setIisSiteState(server: ServerRecord, credentials: ServerCredentials, siteName: string, state: IisResourceState): Promise<IisSiteState> {
    this.validateIisResourceName(siteName, "El nombre del sitio IIS");
    this.validateIisState(state);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setIisSiteState", { siteName, state }), {});
    return { siteName: String(result.siteName ?? siteName), state: String(result.state ?? "unknown").toLowerCase() };
  }

  async getIisAppPoolState(server: ServerRecord, credentials: ServerCredentials, appPoolName: string): Promise<IisAppPoolState> {
    this.validateIisResourceName(appPoolName, "El nombre del pool IIS");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "iisAppPoolState", { appPoolName }), {});
    return { appPoolName: String(result.appPoolName ?? appPoolName), state: String(result.state ?? "unknown").toLowerCase() };
  }

  async setIisAppPoolState(server: ServerRecord, credentials: ServerCredentials, appPoolName: string, state: IisResourceState): Promise<IisAppPoolState> {
    this.validateIisResourceName(appPoolName, "El nombre del pool IIS");
    this.validateIisState(state);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setIisAppPoolState", { appPoolName, state }), {});
    return { appPoolName: String(result.appPoolName ?? appPoolName), state: String(result.state ?? "unknown").toLowerCase() };
  }

  async recycleIisAppPool(server: ServerRecord, credentials: ServerCredentials, appPoolName: string): Promise<IisAppPoolState> {
    this.validateIisResourceName(appPoolName, "El nombre del pool IIS");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "recycleIisAppPool", { appPoolName }), {});
    return { appPoolName: String(result.appPoolName ?? appPoolName), state: String(result.state ?? "unknown").toLowerCase() };
  }

  private validateIisProtocol(protocol: string): asserts protocol is "http" | "https" {
    if (protocol !== "http" && protocol !== "https") throw new Error("El protocolo del binding IIS no es válido");
  }

  private validateIisPort(port: number): void {
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("El puerto del binding IIS no es válido");
  }

  private normalizeIisHostHeader(hostHeader: string | null | undefined): string | null {
    if (hostHeader === null || hostHeader === undefined) return null;
    const value = String(hostHeader).trim().toLowerCase();
    if (value === "") return null;
    if (value.length > 253 || !/^(\*\.)?[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(value) || value.includes("..")) {
      throw new Error("El host del binding IIS no es válido");
    }
    return value;
  }

  private normalizeIisCertificateThumbprint(thumbprint: string | null | undefined): string | null {
    if (thumbprint === null || thumbprint === undefined || String(thumbprint).trim() === "") return null;
    const normalized = String(thumbprint).replace(/[\s:]/g, "").toUpperCase();
    if (!/^[0-9A-F]{40}$/.test(normalized)) throw new Error("La huella del certificado del binding IIS no es válida");
    return normalized;
  }

  private normalizeIisBindingInput(input: { siteName: string; protocol: "http" | "https"; port: number; hostHeader: string | null }): {
    siteName: string;
    protocol: "http" | "https";
    port: number;
    hostHeader: string | null;
  } {
    this.validateIisResourceName(input.siteName, "El nombre del sitio IIS");
    this.validateIisProtocol(input.protocol);
    this.validateIisPort(input.port);
    return {
      siteName: input.siteName,
      protocol: input.protocol,
      port: input.port,
      hostHeader: this.normalizeIisHostHeader(input.hostHeader),
    };
  }

  private normalizeIisBindingState(result: Record<string, unknown>, input: { siteName: string; protocol: "http" | "https"; port: number; hostHeader: string | null }): IisBindingState {
    const protocol = result.protocol === "https" ? "https" : result.protocol === "http" ? "http" : input.protocol;
    const portValue = Number(result.port);
    return {
      siteName: String(result.siteName ?? input.siteName),
      protocol,
      port: Number.isInteger(portValue) && portValue >= 1 && portValue <= 65535 ? portValue : input.port,
      hostHeader: this.normalizeIisHostHeader(result.hostHeader === null || result.hostHeader === undefined ? input.hostHeader : String(result.hostHeader)),
      exists: result.exists === true || String(result.exists).toLowerCase() === "true",
      certificateThumbprint: result.certificateThumbprint === null || result.certificateThumbprint === undefined || result.certificateThumbprint === ""
        ? null
        : String(result.certificateThumbprint).replace(/[\s:]/g, "").toUpperCase().slice(0, 64),
    };
  }

  async getIisBindingState(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { siteName: string; protocol: "http" | "https"; port: number; hostHeader: string | null },
  ): Promise<IisBindingState> {
    const normalized = this.normalizeIisBindingInput(input);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "iisBindingState", normalized), {});
    return this.normalizeIisBindingState(result, normalized);
  }

  async addIisBinding(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { siteName: string; protocol: "http" | "https"; port: number; hostHeader: string | null; certificateThumbprint: string | null },
  ): Promise<IisBindingState> {
    const normalized = this.normalizeIisBindingInput(input);
    const thumbprint = this.normalizeIisCertificateThumbprint(input.certificateThumbprint);
    if (normalized.protocol === "https" && !thumbprint) throw new Error("El binding HTTPS requiere un certificado");
    if (normalized.protocol === "http" && thumbprint) throw new Error("El binding HTTP no usa certificado");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "addIisBinding", {
      ...normalized,
      certificateThumbprint: thumbprint,
    }), {});
    const state = this.normalizeIisBindingState(result, normalized);
    if (!state.exists) throw new Error("No se pudo verificar el binding IIS creado");
    if (thumbprint && state.certificateThumbprint && state.certificateThumbprint !== thumbprint) {
      throw new Error("El certificado del binding IIS no coincide con el solicitado");
    }
    return state;
  }

  async removeIisBinding(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { siteName: string; protocol: "http" | "https"; port: number; hostHeader: string | null },
  ): Promise<IisBindingState> {
    const normalized = this.normalizeIisBindingInput(input);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "removeIisBinding", normalized), {});
    const state = this.normalizeIisBindingState(result, normalized);
    if (state.exists) throw new Error("No se pudo verificar la eliminación del binding IIS");
    return state;
  }

  private normalizeIisAppPoolStartMode(value: unknown): "ondemand" | "alwaysrunning" {
    const text = String(value ?? "").toLowerCase();
    return text === "alwaysrunning" || text === "always_running" ? "alwaysrunning" : "ondemand";
  }

  async getIisAppPoolStartMode(server: ServerRecord, credentials: ServerCredentials, appPoolName: string): Promise<IisAppPoolStartModeState> {
    this.validateIisResourceName(appPoolName, "El nombre del pool IIS");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "iisAppPoolStartMode", { appPoolName }), {});
    return {
      appPoolName: String(result.appPoolName ?? appPoolName),
      startMode: this.normalizeIisAppPoolStartMode(result.startMode),
    };
  }

  async setIisAppPoolStartMode(server: ServerRecord, credentials: ServerCredentials, appPoolName: string, startMode: "ondemand" | "alwaysrunning"): Promise<IisAppPoolStartModeState> {
    this.validateIisResourceName(appPoolName, "El nombre del pool IIS");
    if (startMode !== "ondemand" && startMode !== "alwaysrunning") throw new Error("El modo de inicio del pool IIS no es válido");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setIisAppPoolStartMode", { appPoolName, startMode }), {});
    return {
      appPoolName: String(result.appPoolName ?? appPoolName),
      startMode: this.normalizeIisAppPoolStartMode(result.startMode ?? startMode),
    };
  }

  async getWindowsDetails(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsDetails> {
    const raw = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsDetails"), {});
    const textOrNull = (value: unknown) => value === null || value === undefined || value === "" ? null : String(value);
    const osRaw = raw.os === null || raw.os === undefined ? null : asObject<Record<string, unknown>>(raw.os, {});
    const os: WindowsOsDetails | null = osRaw ? {
      caption: String(osRaw.caption ?? ""),
      version: String(osRaw.version ?? ""),
      build: String(osRaw.build ?? ""),
      architecture: String(osRaw.architecture ?? ""),
      installedAt: textOrNull(osRaw.installedAt),
      lastBootAt: textOrNull(osRaw.lastBootAt),
    } : null;
    const hardwareRaw = raw.hardware === null || raw.hardware === undefined ? null : asObject<Record<string, unknown>>(raw.hardware, {});
    const hardware: WindowsHardwareDetails | null = hardwareRaw ? {
      manufacturer: textOrNull(hardwareRaw.manufacturer),
      model: textOrNull(hardwareRaw.model),
      totalMemoryBytes: typeof hardwareRaw.totalMemoryBytes === "number" ? hardwareRaw.totalMemoryBytes : null,
      processorNames: Array.isArray(hardwareRaw.processorNames) ? hardwareRaw.processorNames.map(String).slice(0, 20) : [],
    } : null;
    const biosRaw = raw.bios === null || raw.bios === undefined ? null : asObject<Record<string, unknown>>(raw.bios, {});
    const bios: WindowsBiosDetails | null = biosRaw ? {
      manufacturer: textOrNull(biosRaw.manufacturer),
      version: textOrNull(biosRaw.version),
      releaseDate: textOrNull(biosRaw.releaseDate),
    } : null;
    const licensing: WindowsLicenseInfo[] = (Array.isArray(raw.licensing) ? raw.licensing : []).slice(0, 20).map((item) => {
      const entry = asObject<Record<string, unknown>>(item, {});
      return { name: String(entry.name ?? ""), description: textOrNull(entry.description), licenseStatus: textOrNull(entry.licenseStatus) };
    }).filter((entry) => entry.name.length > 0);
    const physicalDisks: WindowsPhysicalDiskInfo[] = (Array.isArray(raw.physicalDisks) ? raw.physicalDisks : []).slice(0, 50).map((item) => {
      const entry = asObject<Record<string, unknown>>(item, {});
      return {
        index: Number.isFinite(Number(entry.index)) ? Number(entry.index) : 0,
        friendlyName: String(entry.friendlyName ?? ""),
        mediaType: textOrNull(entry.mediaType),
        sizeBytes: typeof entry.sizeBytes === "number" ? entry.sizeBytes : null,
        healthStatus: textOrNull(entry.healthStatus),
      };
    });
    return { supported: raw.supported !== false, os, hardware, bios, licensing, physicalDisks };
  }

  async getIisInventory(server: ServerRecord, credentials: ServerCredentials): Promise<IisInventory> {
    const raw = asObject<Record<string, unknown>>(await this.run(server, credentials, "iisInventory"), {});
    const sitesRaw = Array.isArray(raw.sites) ? raw.sites : [];
    const poolsRaw = Array.isArray(raw.appPools) ? raw.appPools : [];
    const applicationsRaw = Array.isArray(raw.applications) ? raw.applications : [];
    const virtualDirectoriesRaw = Array.isArray(raw.virtualDirectories) ? raw.virtualDirectories : [];
    const optionalText = (value: unknown): string | null => value === null || value === undefined || value === "" ? null : String(value);
    const sites: IisSiteInfo[] = sitesRaw.slice(0, 100).map((item) => {
      const site = asObject<Record<string, unknown>>(item, {});
      const bindingsRaw = Array.isArray(site.bindings) ? site.bindings : [];
      return {
        name: String(site.name ?? ""),
        state: String(site.state ?? "unknown").toLowerCase(),
        physicalPath: optionalText(site.physicalPath),
        logDirectory: optionalText(site.logDirectory),
        bindings: bindingsRaw.slice(0, 50).map((bindingItem) => {
          const binding = asObject<Record<string, unknown>>(bindingItem, {});
          const certificateThumbprint = binding.certificateThumbprint === null || binding.certificateThumbprint === undefined || binding.certificateThumbprint === ""
            ? null
            : String(binding.certificateThumbprint).replace(/[\s:]/g, "").toUpperCase().slice(0, 64);
          return {
            protocol: String(binding.protocol ?? ""),
            bindingInformation: String(binding.bindingInformation ?? ""),
            certificateThumbprint,
            sslFlags: binding.sslFlags === null || binding.sslFlags === undefined || binding.sslFlags === "" ? null : String(binding.sslFlags).slice(0, 32),
          };
        }),
      };
    }).filter((site) => site.name.length > 0);
    const appPools: IisAppPoolInfo[] = poolsRaw.slice(0, 100).map((item) => {
      const pool = asObject<Record<string, unknown>>(item, {});
      return {
        name: String(pool.name ?? ""),
        state: String(pool.state ?? "unknown").toLowerCase(),
        managedRuntimeVersion: pool.managedRuntimeVersion === null || pool.managedRuntimeVersion === undefined || pool.managedRuntimeVersion === "" ? null : String(pool.managedRuntimeVersion),
      };
    }).filter((pool) => pool.name.length > 0);
    const applications: IisApplicationInfo[] = applicationsRaw.slice(0, 200).map((item) => {
      const application = asObject<Record<string, unknown>>(item, {});
      return {
        siteName: String(application.siteName ?? ""),
        path: String(application.path ?? ""),
        applicationPool: optionalText(application.applicationPool),
        physicalPath: optionalText(application.physicalPath),
        enabledProtocols: optionalText(application.enabledProtocols),
      };
    }).filter((application) => application.siteName.length > 0 && application.path.length > 0);
    const virtualDirectories: IisVirtualDirectoryInfo[] = virtualDirectoriesRaw.slice(0, 200).map((item) => {
      const virtualDirectory = asObject<Record<string, unknown>>(item, {});
      return {
        siteName: String(virtualDirectory.siteName ?? ""),
        path: String(virtualDirectory.path ?? ""),
        physicalPath: optionalText(virtualDirectory.physicalPath),
        applicationPool: optionalText(virtualDirectory.applicationPool),
      };
    }).filter((virtualDirectory) => virtualDirectory.siteName.length > 0 && virtualDirectory.path.length > 0);
    return { supported: raw.supported !== false, sites, appPools, applications, virtualDirectories };
  }

  async getWindowsFeatures(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsFeaturesInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsFeatures"), {});
    const source = result.source === "windows_feature" || result.source === "optional_feature" ? result.source : null;
    const features = (Array.isArray(result.features) ? result.features : []).slice(0, 200).map((item) => {
      const feature = asObject<Record<string, unknown>>(item, {});
      return {
        name: String(feature.name ?? "").slice(0, 200),
        displayName: String(feature.displayName ?? feature.name ?? "").slice(0, 200),
        state: String(feature.state ?? "Unknown").slice(0, 64),
      };
    }).filter((feature) => feature.name.length > 0);
    return { supported: result.supported === true || String(result.supported).toLowerCase() === "true", source, features };
  }

  async getWindowsVolumes(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsVolumesInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsVolumes"), {});
    const toNumber = (value: unknown): number | null => {
      const numeric = Number(value);
      return Number.isFinite(numeric) ? numeric : null;
    };
    const toText = (value: unknown): string | null => value === null || value === undefined || value === "" ? null : String(value).slice(0, 128);
    const volumes = (Array.isArray(result.volumes) ? result.volumes : []).slice(0, 50).map((item) => {
      const volume = asObject<Record<string, unknown>>(item, {});
      const sizeBytes = toNumber(volume.sizeBytes);
      const freeBytes = toNumber(volume.freeBytes);
      const usedPercent = sizeBytes !== null && freeBytes !== null && sizeBytes > 0
        ? Math.round(((sizeBytes - Math.max(0, freeBytes)) / sizeBytes) * 1000) / 10
        : null;
      const encrypted = toNumber(volume.encryptedPercent);
      return {
        driveLetter: String(volume.driveLetter ?? "").replace(/:$/, "").slice(0, 1).toUpperCase(),
        label: toText(volume.label),
        fileSystem: toText(volume.fileSystem),
        healthStatus: toText(volume.healthStatus),
        sizeBytes,
        freeBytes,
        usedPercent,
        bitLockerStatus: toText(volume.bitLockerStatus),
        bitLockerProtectionStatus: toText(volume.bitLockerProtectionStatus),
        encryptedPercent: encrypted !== null && encrypted >= 0 && encrypted <= 100 ? Math.round(encrypted) : null,
      };
    }).filter((volume) => volume.driveLetter.length > 0);
    return {
      supported: result.supported === true || String(result.supported).toLowerCase() === "true",
      bitLockerAvailable: result.bitLockerAvailable === true || String(result.bitLockerAvailable).toLowerCase() === "true",
      volumes,
    };
  }

  async getWindowsHotfixes(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsHotfixesInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsHotfixes"), {});
    const toText = (value: unknown): string | null => value === null || value === undefined || value === "" ? null : String(value).slice(0, 200);
    const hotfixes = (Array.isArray(result.hotfixes) ? result.hotfixes : []).slice(0, 100).map((item) => {
      const hotfix = asObject<Record<string, unknown>>(item, {});
      return {
        hotfixId: String(hotfix.hotfixId ?? "").slice(0, 100),
        description: toText(hotfix.description),
        caption: toText(hotfix.caption),
        installedBy: toText(hotfix.installedBy),
        installedOn: toText(hotfix.installedOn),
      };
    }).filter((hotfix) => hotfix.hotfixId.length > 0);
    return {
      supported: result.supported === true || String(result.supported).toLowerCase() === "true",
      hotfixes,
    };
  }

  async getWindowsFirewallPolicy(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsFirewallPolicy> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsFirewallPolicy"), {});
    const toText = (value: unknown): string | null => value === null || value === undefined || value === "" ? null : String(value).slice(0, 200);
    const toBool = (value: unknown): boolean | null => value === true || String(value).toLowerCase() === "true"
      ? true
      : value === false || String(value).toLowerCase() === "false"
        ? false
        : null;
    const profiles = (Array.isArray(result.profiles) ? result.profiles : []).slice(0, 10).map((item) => {
      const profile = asObject<Record<string, unknown>>(item, {});
      const logMaxSize = Number(profile.logMaxSizeKilobytes);
      return {
        name: String(profile.name ?? "").slice(0, 64),
        enabled: profile.enabled === true || String(profile.enabled).toLowerCase() === "true",
        defaultInboundAction: toText(profile.defaultInboundAction),
        defaultOutboundAction: toText(profile.defaultOutboundAction),
        logBlocked: toBool(profile.logBlocked),
        logAllowed: toBool(profile.logAllowed),
        logFileName: toText(profile.logFileName),
        logMaxSizeKilobytes: Number.isFinite(logMaxSize) && logMaxSize >= 0 ? Math.round(logMaxSize) : null,
      };
    }).filter((profile) => profile.name.length > 0);
    const rules = (Array.isArray(result.rules) ? result.rules : []).slice(0, 500).map((item) => {
      const rule = asObject<Record<string, unknown>>(item, {});
      return {
        name: String(rule.name ?? "").slice(0, 200),
        displayName: String(rule.displayName ?? rule.name ?? "").slice(0, 200),
        enabled: rule.enabled === true || String(rule.enabled).toLowerCase() === "true",
        direction: toText(rule.direction),
        action: toText(rule.action),
        profile: toText(rule.profile),
        description: toText(rule.description),
      };
    }).filter((rule) => rule.name.length > 0);
    return {
      supported: result.supported === true || String(result.supported).toLowerCase() === "true",
      profiles,
      rules,
      truncated: result.truncated === true || String(result.truncated).toLowerCase() === "true",
    };
  }

  private validateFirewallProfile(profile: string): asserts profile is WindowsFirewallProfileName {
    if (profile !== "domain" && profile !== "private" && profile !== "public") throw new Error("El perfil de firewall no es válido");
  }

  private normalizeFirewallProfileState(profile: WindowsFirewallProfileName, result: Record<string, unknown>): WindowsFirewallProfileState {
    const action = (value: unknown, fallback: "allow" | "block"): "allow" | "block" => {
      const text = String(value ?? "").toLowerCase();
      return text === "allow" || text === "block" ? text : fallback;
    };
    const readBool = (value: unknown): boolean => value === true || String(value).toLowerCase() === "true";
    const maxKb = Number(result.logMaxSizeKilobytes);
    return {
      profile,
      enabled: readBool(result.enabled),
      defaultInboundAction: action(result.defaultInboundAction, "block"),
      defaultOutboundAction: action(result.defaultOutboundAction, "allow"),
      logBlocked: readBool(result.logBlocked),
      logAllowed: readBool(result.logAllowed),
      logFileName: result.logFileName === null || result.logFileName === undefined || result.logFileName === ""
        ? null
        : String(result.logFileName).slice(0, 300),
      logMaxSizeKilobytes: Number.isFinite(maxKb) && maxKb >= 0 ? Math.round(maxKb) : null,
    };
  }

  async listWindowsFirewallProfiles(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsFirewallProfileState[]> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsFirewallProfiles"), {});
    const profiles: WindowsFirewallProfileState[] = [];
    for (const item of (Array.isArray(result.profiles) ? result.profiles : []).slice(0, 10)) {
      const entry = asObject<Record<string, unknown>>(item, {});
      const name = String(entry.profile ?? entry.name ?? "").toLowerCase();
      if (name !== "domain" && name !== "private" && name !== "public") continue;
      profiles.push(this.normalizeFirewallProfileState(name, entry));
    }
    return profiles;
  }

  async getWindowsFirewallProfileState(server: ServerRecord, credentials: ServerCredentials, profile: WindowsFirewallProfileName): Promise<WindowsFirewallProfileState> {
    this.validateFirewallProfile(profile);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsFirewallProfileState", { profile }), {});
    return this.normalizeFirewallProfileState(profile, result);
  }

  async setWindowsFirewallProfileEnabled(server: ServerRecord, credentials: ServerCredentials, profile: WindowsFirewallProfileName, enabled: boolean): Promise<WindowsFirewallProfileState> {
    this.validateFirewallProfile(profile);
    if (typeof enabled !== "boolean") throw new Error("El estado del perfil de firewall no es válido");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsFirewallProfileEnabled", { profile, enabled }), {});
    return this.normalizeFirewallProfileState(profile, result);
  }

  async setWindowsFirewallProfileDefaults(
    server: ServerRecord,
    credentials: ServerCredentials,
    profile: WindowsFirewallProfileName,
    defaults: { defaultInboundAction: "allow" | "block"; defaultOutboundAction: "allow" | "block" },
  ): Promise<WindowsFirewallProfileState> {
    this.validateFirewallProfile(profile);
    if (defaults.defaultInboundAction !== "allow" && defaults.defaultInboundAction !== "block") throw new Error("La acción entrante del perfil de firewall no es válida");
    if (defaults.defaultOutboundAction !== "allow" && defaults.defaultOutboundAction !== "block") throw new Error("La acción saliente del perfil de firewall no es válida");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsFirewallProfileDefaults", {
      profile,
      defaultInboundAction: defaults.defaultInboundAction,
      defaultOutboundAction: defaults.defaultOutboundAction,
    }), {});
    return this.normalizeFirewallProfileState(profile, result);
  }

  async setWindowsFirewallProfileLogging(
    server: ServerRecord,
    credentials: ServerCredentials,
    profile: WindowsFirewallProfileName,
    logging: { logBlocked: boolean; logAllowed: boolean; logMaxSizeKilobytes: number },
  ): Promise<WindowsFirewallProfileState> {
    this.validateFirewallProfile(profile);
    if (typeof logging.logBlocked !== "boolean" || typeof logging.logAllowed !== "boolean") throw new Error("La configuración de logging del perfil de firewall no es válida");
    if (!Number.isInteger(logging.logMaxSizeKilobytes) || logging.logMaxSizeKilobytes < 1 || logging.logMaxSizeKilobytes > 32767) {
      throw new Error("El tamaño del log de firewall debe estar entre 1 y 32767 KB");
    }
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsFirewallProfileLogging", {
      profile,
      logBlocked: logging.logBlocked,
      logAllowed: logging.logAllowed,
      logMaxSizeKilobytes: logging.logMaxSizeKilobytes,
    }), {});
    return this.normalizeFirewallProfileState(profile, result);
  }

  private validateNetworkInterfaceIndex(interfaceIndex: number): void {
    if (!Number.isInteger(interfaceIndex) || interfaceIndex < 1 || interfaceIndex > 9999) {
      throw new Error("El índice de interfaz de red no es válido");
    }
  }

  private normalizeNetworkProfileCategory(value: unknown): WindowsNetworkProfileCategory {
    const text = String(value ?? "").toLowerCase();
    if (text === "domain" || text === "domainauthenticated") return "domain";
    if (text === "private") return "private";
    if (text === "public") return "public";
    return "unknown";
  }

  private normalizeNetworkProfileState(result: Record<string, unknown>, interfaceIndex: number): WindowsNetworkProfileState {
    const index = Number(result.interfaceIndex);
    return {
      interfaceIndex: Number.isInteger(index) && index > 0 ? index : interfaceIndex,
      name: String(result.name ?? "").slice(0, 200),
      interfaceAlias: String(result.interfaceAlias ?? "").slice(0, 200),
      networkCategory: this.normalizeNetworkProfileCategory(result.networkCategory),
    };
  }

  private normalizeWindowsCertificateThumbprint(thumbprint: string): string {
    const normalized = String(thumbprint ?? "").replace(/[\s:]/g, "").toUpperCase();
    if (!/^[0-9A-F]{40}$/.test(normalized)) throw new Error("La huella del certificado no es válida");
    return normalized;
  }

  private normalizeWindowsCertificateState(result: Record<string, unknown>, thumbprint: string): WindowsCertificateState {
    const exists = result.exists === true || String(result.exists).toLowerCase() === "true";
    return {
      store: "my",
      thumbprint: String(result.thumbprint ?? thumbprint).replace(/[\s:]/g, "").toUpperCase(),
      exists,
      subject: exists && result.subject !== null && result.subject !== undefined && result.subject !== "" ? String(result.subject).slice(0, 500) : null,
      notAfter: exists && result.notAfter !== null && result.notAfter !== undefined && result.notAfter !== "" ? String(result.notAfter).slice(0, 64) : null,
      hasPrivateKey: exists && (result.hasPrivateKey === true || String(result.hasPrivateKey).toLowerCase() === "true"),
    };
  }

  async getWindowsCertificates(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsCertificatesInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsCertificates"), {});
    const toText = (value: unknown, maxLength = 300): string | null => value === null || value === undefined || value === "" ? null : String(value).slice(0, maxLength);
    const toNumber = (value: unknown): number | null => {
      if (value === null || value === undefined || value === "") return null;
      const numeric = Number(value);
      return Number.isFinite(numeric) ? Math.round(numeric) : null;
    };
    const certificates: WindowsCertificateInfo[] = (Array.isArray(result.certificates) ? result.certificates : []).slice(0, 200).map((item) => {
      const cert = asObject<Record<string, unknown>>(item, {});
      return {
        store: String(cert.store ?? "").slice(0, 64),
        thumbprint: String(cert.thumbprint ?? "").replace(/[\s:]/g, "").toUpperCase().slice(0, 64),
        subject: String(cert.subject ?? "").slice(0, 500),
        issuer: toText(cert.issuer, 500),
        serialNumber: toText(cert.serialNumber, 128),
        notBefore: toText(cert.notBefore, 64),
        notAfter: toText(cert.notAfter, 64),
        daysRemaining: toNumber(cert.daysRemaining),
        hasPrivateKey: cert.hasPrivateKey === true || String(cert.hasPrivateKey).toLowerCase() === "true",
        friendlyName: toText(cert.friendlyName, 200),
      };
    }).filter((cert) => cert.store.length > 0 && cert.thumbprint.length > 0);
    return {
      supported: result.supported === true || String(result.supported).toLowerCase() === "true",
      certificates,
    };
  }

  async getWindowsCertificateState(server: ServerRecord, credentials: ServerCredentials, thumbprint: string): Promise<WindowsCertificateState> {
    const normalized = this.normalizeWindowsCertificateThumbprint(thumbprint);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsCertificateState", { thumbprint: normalized }), {});
    return this.normalizeWindowsCertificateState(result, normalized);
  }

  async importWindowsCertificate(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { thumbprint: string; pfxBase64: string; password: string },
  ): Promise<WindowsCertificateState> {
    const normalized = this.normalizeWindowsCertificateThumbprint(input.thumbprint);
    if (typeof input.pfxBase64 !== "string" || input.pfxBase64.length < 100 || input.pfxBase64.length > 200_000 || !/^[A-Za-z0-9+/=\s]+$/.test(input.pfxBase64)) {
      throw new Error("El contenido PFX en base64 no es válido");
    }
    if (typeof input.password !== "string" || input.password.length < 1 || input.password.length > 128 || /[\u0000-\u001f\u007f]/.test(input.password)) {
      throw new Error("La contraseña del PFX no es válida");
    }
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "importWindowsCertificate", {
      thumbprint: normalized,
      pfxBase64: input.pfxBase64,
      password: input.password,
    }), {});
    const state = this.normalizeWindowsCertificateState(result, normalized);
    if (!state.exists || state.thumbprint !== normalized) throw new Error("Windows no confirmó la importación del certificado");
    return state;
  }

  async removeWindowsCertificate(server: ServerRecord, credentials: ServerCredentials, thumbprint: string): Promise<WindowsCertificateState> {
    const normalized = this.normalizeWindowsCertificateThumbprint(thumbprint);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "removeWindowsCertificate", { thumbprint: normalized }), {});
    const state = this.normalizeWindowsCertificateState(result, normalized);
    if (state.exists) throw new Error("Windows no confirmó la eliminación del certificado");
    return state;
  }

  async getWindowsDisksInventory(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsDisksInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsDisks"), {});
    const toText = (value: unknown, maxLength = 200): string | null => value === null || value === undefined || value === "" ? null : String(value).slice(0, maxLength);
    const toNumber = (value: unknown): number | null => {
      if (value === null || value === undefined || value === "") return null;
      const numeric = Number(value);
      return Number.isFinite(numeric) ? Math.round(numeric) : null;
    };
    const disks: WindowsStorageDiskInfo[] = (Array.isArray(result.disks) ? result.disks : []).slice(0, 50).map((item) => {
      const disk = asObject<Record<string, unknown>>(item, {});
      return {
        number: toNumber(disk.number) ?? 0,
        friendlyName: String(disk.friendlyName ?? "").slice(0, 200),
        serialNumber: toText(disk.serialNumber, 200),
        mediaType: toText(disk.mediaType, 64),
        busType: toText(disk.busType, 64),
        sizeBytes: toNumber(disk.sizeBytes),
        healthStatus: toText(disk.healthStatus, 64),
        operationalStatus: toText(disk.operationalStatus, 200),
        usage: toText(disk.usage, 64),
        firmwareVersion: toText(disk.firmwareVersion, 100),
        temperatureCelsius: toNumber(disk.temperatureCelsius),
        wearPercent: toNumber(disk.wearPercent),
        powerOnHours: toNumber(disk.powerOnHours),
        readErrorsTotal: toNumber(disk.readErrorsTotal),
        writeErrorsTotal: toNumber(disk.writeErrorsTotal),
      };
    }).filter((disk) => disk.friendlyName.length > 0);
    return {
      supported: result.supported === true || String(result.supported).toLowerCase() === "true",
      smartAvailable: result.smartAvailable === true || String(result.smartAvailable).toLowerCase() === "true",
      disks,
    };
  }

  async getWindowsDiskQuotasInventory(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsDiskQuotasInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsDiskQuotas"), {});
    const toText = (value: unknown, maxLength = 300): string | null => value === null || value === undefined || value === "" ? null : String(value).slice(0, maxLength);
    const toNumber = (value: unknown): number | null => {
      if (value === null || value === undefined || value === "") return null;
      const numeric = Number(value);
      return Number.isFinite(numeric) && numeric >= 0 ? Math.round(numeric) : null;
    };
    const quotas: WindowsDiskQuotaEntry[] = (Array.isArray(result.quotas) ? result.quotas : []).slice(0, 200).map((item) => {
      const quota = asObject<Record<string, unknown>>(item, {});
      return {
        volume: toText(quota.volume),
        user: toText(quota.user),
        usedBytes: toNumber(quota.usedBytes),
        limitBytes: toNumber(quota.limitBytes),
        warningLimitBytes: toNumber(quota.warningLimitBytes),
        status: toText(quota.status, 64),
      };
    });
    return {
      supported: result.supported === true || String(result.supported).toLowerCase() === "true",
      quotasAvailable: result.quotasAvailable === true || String(result.quotasAvailable).toLowerCase() === "true",
      quotas,
    };
  }

  private normalizeWindowsDriveLetter(driveLetter: string): string {
    const normalized = String(driveLetter ?? "").trim().replace(/:$/, "").toUpperCase();
    if (!/^[A-Z]$/.test(normalized)) throw new Error("La letra de volumen no es válida");
    return normalized;
  }

  private normalizeWindowsVolumeExtendState(result: Record<string, unknown>, driveLetter: string): WindowsVolumeExtendState {
    const toNumber = (value: unknown): number | null => {
      if (value === null || value === undefined || value === "") return null;
      const numeric = Number(value);
      return Number.isFinite(numeric) && numeric >= 0 ? Math.round(numeric) : null;
    };
    const exists = result.exists === true || String(result.exists).toLowerCase() === "true";
    return {
      driveLetter: this.normalizeWindowsDriveLetter(String(result.driveLetter ?? driveLetter)),
      exists,
      sizeBytes: exists ? toNumber(result.sizeBytes) : null,
      maxSupportedBytes: exists ? toNumber(result.maxSupportedBytes) : null,
      fileSystem: exists && result.fileSystem !== null && result.fileSystem !== undefined && result.fileSystem !== ""
        ? String(result.fileSystem).slice(0, 32)
        : null,
      partitionNumber: exists ? toNumber(result.partitionNumber) : null,
    };
  }

  async getWindowsVolumeExtendState(server: ServerRecord, credentials: ServerCredentials, driveLetter: string): Promise<WindowsVolumeExtendState> {
    const letter = this.normalizeWindowsDriveLetter(driveLetter);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsVolumeExtendState", { driveLetter: letter }), {});
    return this.normalizeWindowsVolumeExtendState(result, letter);
  }

  async extendWindowsVolume(server: ServerRecord, credentials: ServerCredentials, driveLetter: string, sizeBytes: number): Promise<WindowsVolumeExtendState> {
    const letter = this.normalizeWindowsDriveLetter(driveLetter);
    if (!Number.isSafeInteger(sizeBytes) || sizeBytes <= 0) throw new Error("El tamaño de volumen no es válido");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "extendWindowsVolume", { driveLetter: letter, sizeBytes }), {});
    return this.normalizeWindowsVolumeExtendState(result, letter);
  }

  private optionalInteger(value: unknown): number | null {
    if (value === null || value === undefined || value === "") return null;
    const numeric = Number(value);
    return Number.isFinite(numeric) && numeric >= 0 ? Math.round(numeric) : null;
  }

  private normalizeWindowsVolumeCreationState(result: Record<string, unknown>, diskNumber: number, driveLetter: string): WindowsVolumeCreationState {
    const volumeExists = result.volumeExists === true || String(result.volumeExists).toLowerCase() === "true";
    const diskExists = result.diskExists === true || String(result.diskExists).toLowerCase() === "true";
    return {
      driveLetter: this.normalizeWindowsDriveLetter(String(result.driveLetter ?? driveLetter)),
      volumeExists,
      volumeSizeBytes: volumeExists ? this.optionalInteger(result.volumeSizeBytes) : null,
      fileSystem: volumeExists && result.fileSystem !== null && result.fileSystem !== undefined && result.fileSystem !== ""
        ? String(result.fileSystem).slice(0, 32)
        : null,
      diskNumber: this.optionalInteger(result.diskNumber) ?? diskNumber,
      diskExists,
      diskSizeBytes: diskExists ? this.optionalInteger(result.diskSizeBytes) : null,
      diskAllocatedBytes: diskExists ? this.optionalInteger(result.diskAllocatedBytes) : null,
      diskFreeBytes: diskExists ? this.optionalInteger(result.diskFreeBytes) : null,
      partitionStyle: diskExists && result.partitionStyle !== null && result.partitionStyle !== undefined && result.partitionStyle !== ""
        ? String(result.partitionStyle).slice(0, 32)
        : null,
    };
  }

  async getWindowsVolumeCreationState(server: ServerRecord, credentials: ServerCredentials, diskNumber: number, driveLetter: string): Promise<WindowsVolumeCreationState> {
    if (!Number.isInteger(diskNumber) || diskNumber < 0 || diskNumber > 999) throw new Error("El número de disco no es válido");
    const letter = this.normalizeWindowsDriveLetter(driveLetter);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsVolumeCreationState", { diskNumber, driveLetter: letter }), {});
    return this.normalizeWindowsVolumeCreationState(result, diskNumber, letter);
  }

  async createWindowsVolume(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { diskNumber: number; driveLetter: string; sizeBytes: number; fileSystem: "NTFS" | "ReFS" },
  ): Promise<WindowsVolumeCreationState> {
    if (!Number.isInteger(input.diskNumber) || input.diskNumber < 0 || input.diskNumber > 999) throw new Error("El número de disco no es válido");
    const letter = this.normalizeWindowsDriveLetter(input.driveLetter);
    if (!Number.isSafeInteger(input.sizeBytes) || input.sizeBytes <= 0) throw new Error("El tamaño de volumen no es válido");
    if (input.fileSystem !== "NTFS" && input.fileSystem !== "ReFS") throw new Error("El sistema de archivos no es válido");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "createWindowsVolume", {
      diskNumber: input.diskNumber,
      driveLetter: letter,
      sizeBytes: input.sizeBytes,
      fileSystem: input.fileSystem,
    }), {});
    return this.normalizeWindowsVolumeCreationState(result, input.diskNumber, letter);
  }

  private normalizeWindowsRestorePointState(result: Record<string, unknown>, description: string): WindowsRestorePointState {
    const exists = result.exists === true || String(result.exists).toLowerCase() === "true";
    return {
      supported: result.supported === true || String(result.supported).toLowerCase() === "true",
      description: String(result.description ?? description),
      exists,
      sequenceNumber: exists ? this.optionalInteger(result.sequenceNumber) : null,
      createdAt: exists && result.createdAt !== null && result.createdAt !== undefined && result.createdAt !== "" ? String(result.createdAt) : null,
    };
  }

  async getWindowsRestorePointState(server: ServerRecord, credentials: ServerCredentials, description: string): Promise<WindowsRestorePointState> {
    if (!description || description.length < 3 || description.length > 100 || /[\u0000-\u001f\u007f]/.test(description)) throw new Error("La descripción del punto de restauración no es válida");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsRestorePointState", { description }), {});
    return this.normalizeWindowsRestorePointState(result, description);
  }

  async createWindowsRestorePoint(server: ServerRecord, credentials: ServerCredentials, description: string): Promise<WindowsRestorePointState> {
    if (!description || description.length < 3 || description.length > 100 || /[\u0000-\u001f\u007f]/.test(description)) throw new Error("La descripción del punto de restauración no es válida");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "createWindowsRestorePoint", { description }), {});
    return this.normalizeWindowsRestorePointState(result, description);
  }

  async runApprovedPowerShell(server: ServerRecord, credentials: ServerCredentials, request: ApprovedPowerShellRequest): Promise<ApprovedPowerShellResult> {
    const approved = getApprovedPowerShellScript(request.scriptId);
    if (!approved) throw new Error("Script aprobado no encontrado");
    const hash = createHash("sha256").update(request.script).digest("hex");
    if (hash !== request.scriptHash || hash !== approved.scriptHash || request.script !== approved.script) {
      throw new Error("El script aprobado no coincide con su firma");
    }
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "approvedPowerShell", {
      scriptId: approved.id,
      script: approved.script,
      params: request.params,
    }), {});
    return { scriptId: String(result.scriptId ?? approved.id), result: result.result ?? null };
  }

  async getWindowsLocalUsers(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsLocalUsersInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsLocalUsers"), {});
    const toText = (value: unknown, maxLength = 300): string | null => value === null || value === undefined || value === "" ? null : String(value).slice(0, maxLength);
    const toDateText = (value: unknown): string | null => {
      const text = toText(value, 64);
      if (!text) return null;
      const parsed = new Date(text);
      return Number.isNaN(parsed.getTime()) ? text : parsed.toISOString();
    };
    const users: WindowsLocalUserInfo[] = (Array.isArray(result.users) ? result.users : []).slice(0, 200).map((item) => {
      const user = asObject<Record<string, unknown>>(item, {});
      return {
        name: String(user.name ?? "").slice(0, 64),
        sid: toText(user.sid, 128),
        enabled: user.enabled === true || String(user.enabled).toLowerCase() === "true",
        description: toText(user.description, 300),
        lastLogon: toDateText(user.lastLogon),
        passwordExpires: toDateText(user.passwordExpires),
      };
    }).filter((user) => user.name.length > 0);
    const groups: WindowsLocalGroupInfo[] = (Array.isArray(result.groups) ? result.groups : []).slice(0, 50).map((item) => {
      const group = asObject<Record<string, unknown>>(item, {});
      return {
        name: String(group.name ?? "").slice(0, 64),
        sid: toText(group.sid, 128),
        description: toText(group.description, 300),
        members: (Array.isArray(group.members) ? group.members : []).slice(0, 25).map((member) => String(member).slice(0, 200)).filter((member) => member.length > 0),
      };
    }).filter((group) => group.name.length > 0);
    return {
      supported: result.supported === true || String(result.supported).toLowerCase() === "true",
      users,
      groups,
    };
  }

  async getWindowsNetworkProfiles(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsNetworkProfilesInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsNetworkProfiles"), {});
    const profiles: WindowsNetworkProfileInfo[] = (Array.isArray(result.profiles) ? result.profiles : []).slice(0, 50).map((item) => {
      const entry = asObject<Record<string, unknown>>(item, {});
      const state = this.normalizeNetworkProfileState(entry, 0);
      const toText = (value: unknown): string | null => value === null || value === undefined || value === "" ? null : String(value).slice(0, 64);
      return {
        interfaceIndex: state.interfaceIndex,
        name: state.name,
        interfaceAlias: state.interfaceAlias,
        networkCategory: state.networkCategory,
        ipv4Connectivity: toText(entry.ipv4Connectivity),
        ipv6Connectivity: toText(entry.ipv6Connectivity),
      };
    }).filter((profile) => profile.interfaceIndex > 0 && profile.name.length > 0);
    return {
      supported: result.supported === true || String(result.supported).toLowerCase() === "true",
      profiles,
    };
  }

  async getWindowsNetworkProfileState(server: ServerRecord, credentials: ServerCredentials, interfaceIndex: number): Promise<WindowsNetworkProfileState> {
    this.validateNetworkInterfaceIndex(interfaceIndex);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsNetworkProfileState", { interfaceIndex }), {});
    return this.normalizeNetworkProfileState(result, interfaceIndex);
  }

  async setWindowsNetworkProfileCategory(server: ServerRecord, credentials: ServerCredentials, interfaceIndex: number, category: "private" | "public"): Promise<WindowsNetworkProfileState> {
    this.validateNetworkInterfaceIndex(interfaceIndex);
    if (category !== "private" && category !== "public") throw new Error("La categoría del perfil de red no es válida");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsNetworkProfileCategory", { interfaceIndex, category }), {});
    return this.normalizeNetworkProfileState(result, interfaceIndex);
  }

  async getWindowsVssInventory(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsVssInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsVss"), {});
    const toNumber = (value: unknown): number | null => {
      if (value === null || value === undefined || value === "") return null;
      const numeric = Number(value);
      return Number.isFinite(numeric) && numeric >= 0 ? Math.round(numeric) : null;
    };
    const toText = (value: unknown): string | null => value === null || value === undefined || value === "" ? null : String(value).slice(0, 300);
    const shadowCopies = (Array.isArray(result.shadowCopies) ? result.shadowCopies : []).slice(0, 50).map((item) => {
      const copy = asObject<Record<string, unknown>>(item, {});
      return {
        id: String(copy.id ?? "").slice(0, 200),
        volume: toText(copy.volume),
        deviceObject: toText(copy.deviceObject),
        installedAt: toText(copy.installedAt),
      };
    }).filter((copy) => copy.id.length > 0);
    const shadowStorage = (Array.isArray(result.shadowStorage) ? result.shadowStorage : []).slice(0, 50).map((item) => {
      const storage = asObject<Record<string, unknown>>(item, {});
      return {
        volume: toText(storage.volume),
        diffVolume: toText(storage.diffVolume),
        usedBytes: toNumber(storage.usedBytes),
        allocatedBytes: toNumber(storage.allocatedBytes),
        maxBytes: toNumber(storage.maxBytes),
      };
    });
    return {
      supported: result.supported === true || String(result.supported).toLowerCase() === "true",
      vssAvailable: result.vssAvailable === true || String(result.vssAvailable).toLowerCase() === "true",
      shadowCopies,
      shadowStorage,
    };
  }

  async getWindowsSessions(server: ServerRecord, credentials: ServerCredentials): Promise<WindowsSessionsInventory> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsSessions"), {});
    const toText = (value: unknown): string | null => value === null || value === undefined || value === "" ? null : String(value).slice(0, 200);
    const toKind = (value: unknown): WindowsSessionInfo["sessionKind"] => {
      const kind = String(value ?? "").toLowerCase();
      return kind === "interactive" || kind === "rdp" || kind === "cached" ? kind : "other";
    };
    const sessions = (Array.isArray(result.sessions) ? result.sessions : []).slice(0, 100).map((item) => {
      const session = asObject<Record<string, unknown>>(item, {});
      const logonType = Number(session.logonType);
      return {
        logonId: String(session.logonId ?? "").slice(0, 64),
        username: toText(session.username),
        domain: toText(session.domain),
        logonType: Number.isFinite(logonType) ? Math.round(logonType) : null,
        sessionKind: toKind(session.sessionKind),
        startTime: toText(session.startTime),
      };
    }).filter((session) => session.logonId.length > 0);
    return {
      supported: result.supported === true || String(result.supported).toLowerCase() === "true",
      sessions,
    };
  }

  private normalizeLocalUserEnabledState(result: Record<string, unknown>, userName: string): LocalUserEnabledState {
    return {
      userName: String(result.userName ?? userName),
      enabled: result.enabled === true || String(result.enabled).toLowerCase() === "true",
    };
  }

  async getLocalUserEnabledState(server: ServerRecord, credentials: ServerCredentials, userName: string): Promise<LocalUserEnabledState> {
    this.validateWindowsLocalUserName(userName);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "localUserState", { userName }), {});
    return this.normalizeLocalUserEnabledState(result, userName);
  }

  async setLocalUserEnabled(server: ServerRecord, credentials: ServerCredentials, userName: string, enabled: boolean): Promise<LocalUserEnabledState> {
    this.validateWindowsLocalUserName(userName);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setLocalUserEnabled", { userName, enabled }), {});
    return this.normalizeLocalUserEnabledState(result, userName);
  }

  private validateWindowsLocalUserPassword(password: string): void {
    if (typeof password !== "string" || password.length < 12 || password.length > 128 || !/^[\x20-\x7E]+$/.test(password)) {
      throw new Error("La contraseña debe tener entre 12 y 128 caracteres ASCII imprimibles");
    }
  }

  private validateWindowsLocalUserDescription(description: string): void {
    if (typeof description !== "string" || description.length > 48 || /[\u0000-\u001f\u007f]/.test(description)) {
      throw new Error("La descripción del usuario local no es válida");
    }
  }

  private normalizeWindowsLocalUserState(result: Record<string, unknown>, userName: string): WindowsLocalUserState {
    const exists = result.exists === true || String(result.exists).toLowerCase() === "true";
    const enabledValue = result.enabled;
    const enabled = enabledValue === true || String(enabledValue).toLowerCase() === "true"
      ? true
      : enabledValue === false || String(enabledValue).toLowerCase() === "false"
        ? false
        : null;
    const description = result.description === null || result.description === undefined || result.description === ""
      ? null
      : String(result.description).slice(0, 48);
    return {
      userName: String(result.userName ?? userName),
      exists,
      enabled: exists ? enabled : null,
      description: exists ? description : null,
    };
  }

  async getWindowsLocalUserState(server: ServerRecord, credentials: ServerCredentials, userName: string): Promise<WindowsLocalUserState> {
    this.validateWindowsLocalUserName(userName);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "windowsLocalUserState", { userName }), {});
    return this.normalizeWindowsLocalUserState(result, userName);
  }

  async createWindowsLocalUser(
    server: ServerRecord,
    credentials: ServerCredentials,
    input: { userName: string; password: string; description: string | null },
  ): Promise<WindowsLocalUserState> {
    this.validateWindowsLocalUserName(input.userName);
    this.validateWindowsLocalUserPassword(input.password);
    if (input.description !== null && input.description !== undefined) this.validateWindowsLocalUserDescription(input.description);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "createWindowsLocalUser", {
      userName: input.userName,
      password: input.password,
      description: input.description ?? null,
    }), {});
    const state = this.normalizeWindowsLocalUserState(result, input.userName);
    if (!state.exists) throw new Error("Windows no confirmó la creación del usuario local");
    return state;
  }

  async setWindowsLocalUserPassword(server: ServerRecord, credentials: ServerCredentials, userName: string, password: string): Promise<WindowsLocalUserState> {
    this.validateWindowsLocalUserName(userName);
    this.validateWindowsLocalUserPassword(password);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsLocalUserPassword", { userName, password }), {});
    const state = this.normalizeWindowsLocalUserState(result, userName);
    if (!state.exists) throw new Error("El usuario local no existe");
    return state;
  }

  async setWindowsLocalUserDescription(server: ServerRecord, credentials: ServerCredentials, userName: string, description: string): Promise<WindowsLocalUserState> {
    this.validateWindowsLocalUserName(userName);
    this.validateWindowsLocalUserDescription(description);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setWindowsLocalUserDescription", { userName, description }), {});
    const state = this.normalizeWindowsLocalUserState(result, userName);
    if (!state.exists) throw new Error("El usuario local no existe");
    return state;
  }

  async removeWindowsLocalUser(server: ServerRecord, credentials: ServerCredentials, userName: string): Promise<WindowsLocalUserState> {
    this.validateWindowsLocalUserName(userName);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "removeWindowsLocalUser", { userName }), {});
    const state = this.normalizeWindowsLocalUserState(result, userName);
    if (state.exists) throw new Error("Windows no confirmó la eliminación del usuario local");
    return state;
  }

  private normalizeRdpEnabledState(result: Record<string, unknown>): RdpEnabledState {
    const value = String(result.enabled).toLowerCase();
    return { enabled: result.enabled === true || value === "true" || value === "1" };
  }

  async getRdpEnabledState(server: ServerRecord, credentials: ServerCredentials): Promise<RdpEnabledState> {
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "rdpState"), {});
    return this.normalizeRdpEnabledState(result);
  }

  async setRdpEnabled(server: ServerRecord, credentials: ServerCredentials, enabled: boolean): Promise<RdpEnabledState> {
    if (typeof enabled !== "boolean") throw new Error("El estado de RDP no es válido");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setRdpEnabled", { enabled }), {});
    return this.normalizeRdpEnabledState(result);
  }

  private validateLocalGroupInput(groupSid: string, member: string): void {
    if (!(Object.values(windowsLocalGroupSids) as string[]).includes(groupSid)) throw new Error("Grupo local no permitido");
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(member)) throw new Error("El usuario local no es válido");
  }

  private normalizeLocalGroupMemberState(result: Record<string, unknown>, groupSid: string, member: string): LocalGroupMemberState {
    return {
      groupSid: String(result.groupSid ?? groupSid),
      member: String(result.member ?? member),
      present: result.present === true || String(result.present).toLowerCase() === "true",
    };
  }

  async getLocalGroupMemberState(server: ServerRecord, credentials: ServerCredentials, groupSid: string, member: string): Promise<LocalGroupMemberState> {
    this.validateLocalGroupInput(groupSid, member);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "localGroupMemberState", { groupSid, member }), {});
    return this.normalizeLocalGroupMemberState(result, groupSid, member);
  }

  async setLocalGroupMember(server: ServerRecord, credentials: ServerCredentials, groupSid: string, member: string, present: boolean): Promise<LocalGroupMemberState> {
    this.validateLocalGroupInput(groupSid, member);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setLocalGroupMember", { groupSid, member, present }), {});
    return this.normalizeLocalGroupMemberState(result, groupSid, member);
  }

  async getFirewallRuleState(server: ServerRecord, credentials: ServerCredentials, ruleName: string): Promise<FirewallRuleState> {
    this.validateOperationName(ruleName, "El nombre de la regla de firewall");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "firewallRuleState", { ruleName }), {});
    return {
      name: String(result.name ?? ruleName),
      enabled: result.enabled === true || String(result.enabled).toLowerCase() === "true",
      profile: result.profile === null || result.profile === undefined ? null : String(result.profile),
      direction: result.direction === null || result.direction === undefined ? null : String(result.direction),
      action: result.action === null || result.action === undefined ? null : String(result.action),
    };
  }

  async setFirewallRuleEnabled(server: ServerRecord, credentials: ServerCredentials, ruleName: string, enabled: boolean): Promise<FirewallRuleState> {
    this.validateOperationName(ruleName, "El nombre de la regla de firewall");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setFirewallRule", { ruleName, enabled }), {});
    return {
      name: String(result.name ?? ruleName),
      enabled: result.enabled === true || String(result.enabled).toLowerCase() === "true",
      profile: null,
      direction: null,
      action: null,
    };
  }

  private validateTaskPath(taskPath: string): void {
    if (!taskPath || taskPath.length > 260 || !taskPath.startsWith("\\") || !taskPath.endsWith("\\") || taskPath.includes("..") || /[\u0000-\u001f\u007f*?]/.test(taskPath)) {
      throw new Error("La ruta de la tarea programada no es válida");
    }
    if (taskPath.trim().toLowerCase() === "\\infraops\\") {
      throw new Error("La ruta de la tarea programada está reservada para operaciones internas");
    }
  }

  async getScheduledTaskState(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string): Promise<ScheduledTaskState> {
    this.validateOperationName(taskName, "El nombre de la tarea programada");
    this.validateTaskPath(taskPath);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "scheduledTaskState", { taskName, taskPath }), {});
    return {
      taskName: String(result.taskName ?? taskName),
      taskPath: String(result.taskPath ?? taskPath),
      state: String(result.state ?? "Unknown"),
      enabled: result.enabled === true || String(result.enabled).toLowerCase() === "true",
    };
  }

  async setScheduledTaskEnabled(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string, enabled: boolean): Promise<ScheduledTaskState> {
    this.validateOperationName(taskName, "El nombre de la tarea programada");
    this.validateTaskPath(taskPath);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "setScheduledTask", { taskName, taskPath, enabled }), {});
    return {
      taskName: String(result.taskName ?? taskName),
      taskPath: String(result.taskPath ?? taskPath),
      state: String(result.state ?? "Unknown"),
      enabled: result.enabled === true || String(result.enabled).toLowerCase() === "true",
    };
  }

  async getScheduledTaskRunState(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string): Promise<ScheduledTaskState> {
    this.validateOperationName(taskName, "El nombre de la tarea programada");
    this.validateTaskPath(taskPath);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "scheduledTaskRunState", { taskName, taskPath }), {});
    return {
      taskName: String(result.taskName ?? taskName),
      taskPath: String(result.taskPath ?? taskPath),
      state: String(result.state ?? "Unknown"),
      enabled: result.enabled === true || String(result.enabled).toLowerCase() === "true",
    };
  }

  async getScheduledTaskSnapshot(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string): Promise<ScheduledTaskSnapshot> {
    this.validateOperationName(taskName, "El nombre de la tarea programada");
    this.validateTaskPath(taskPath);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "scheduledTaskSnapshot", { taskName, taskPath }), {});
    const exists = result.exists === true || String(result.exists).toLowerCase() === "true";
    const xml = exists && typeof result.xml === "string" && result.xml.length > 0 ? result.xml : null;
    if (exists && !xml) throw new Error("No se pudo exportar el XML de la tarea programada");
    if (xml && xml.length > 512 * 1024) throw new Error("El XML de la tarea programada excede el tamaño permitido");
    return { exists, xml };
  }

  private validateScheduledTaskDefinition(definition: ScheduledTaskDefinition): void {
    this.validateOperationName(definition.taskName, "El nombre de la tarea programada");
    this.validateTaskPath(definition.taskPath);
    if (isReservedWindowsTask(definition.taskPath, definition.taskName)) {
      throw new Error("La tarea programada está reservada para operaciones de energía");
    }
    if (!/^[A-Za-z]:\\(?:[A-Za-z0-9_.@#$&+()\- ]+\\)*[A-Za-z0-9_.@#$&+()\- ]+\.exe$/.test(definition.program) || definition.program.split("\\").some((part) => part === "." || part === ".." || part.trim() !== part) || isProtectedWindowsProgram(definition.program)) {
      throw new Error("El ejecutable de la tarea programada no es válido");
    }
    if (definition.arguments !== null && (definition.arguments.length > 500 || !/^[\x20-\x7E]*$/.test(definition.arguments))) {
      throw new Error("Los argumentos de la tarea programada no son válidos");
    }
    if (definition.triggerType === "daily") {
      if (!definition.startTime || !/^([01]\d|2[0-3]):[0-5]\d$/.test(definition.startTime)) throw new Error("La hora diaria de la tarea programada no es válida");
    } else if (definition.triggerType === "startup") {
      if (definition.startTime !== null) throw new Error("La tarea startup no acepta hora");
    } else {
      throw new Error("El trigger de la tarea programada no es válido");
    }
  }

  private normalizeScheduledTaskState(result: Record<string, unknown>, taskName: string, taskPath: string): ScheduledTaskState {
    return {
      taskName: String(result.taskName ?? taskName),
      taskPath: String(result.taskPath ?? taskPath),
      state: String(result.state ?? "Unknown"),
      enabled: result.enabled === true || String(result.enabled).toLowerCase() === "true",
    };
  }

  async registerScheduledTask(server: ServerRecord, credentials: ServerCredentials, definition: ScheduledTaskDefinition, force: boolean): Promise<ScheduledTaskState> {
    this.validateScheduledTaskDefinition(definition);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "registerScheduledTask", {
      taskName: definition.taskName,
      taskPath: definition.taskPath,
      program: definition.program,
      arguments: definition.arguments,
      triggerType: definition.triggerType,
      startTime: definition.startTime,
      force: force === true,
    }), {});
    return this.normalizeScheduledTaskState(result, definition.taskName, definition.taskPath);
  }

  async unregisterScheduledTask(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string): Promise<void> {
    this.validateOperationName(taskName, "El nombre de la tarea programada");
    this.validateTaskPath(taskPath);
    await this.run(server, credentials, "unregisterScheduledTask", { taskName, taskPath });
  }

  async restoreScheduledTask(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string, xml: string): Promise<ScheduledTaskState> {
    this.validateOperationName(taskName, "El nombre de la tarea programada");
    this.validateTaskPath(taskPath);
    if (!xml || xml.length > 512 * 1024) throw new Error("El XML de la tarea programada no es válido");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "restoreScheduledTask", { taskName, taskPath, xml }), {});
    return this.normalizeScheduledTaskState(result, taskName, taskPath);
  }

  async runScheduledTask(server: ServerRecord, credentials: ServerCredentials, taskName: string, taskPath: string): Promise<ScheduledTaskState> {
    this.validateOperationName(taskName, "El nombre de la tarea programada");
    this.validateTaskPath(taskPath);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "runScheduledTask", { taskName, taskPath }), {});
    return {
      taskName: String(result.taskName ?? taskName),
      taskPath: String(result.taskPath ?? taskPath),
      state: String(result.state ?? "Unknown"),
      enabled: result.enabled === true || String(result.enabled).toLowerCase() === "true",
    };
  }

  async systemInfo(server: ServerRecord, credentials: ServerCredentials): Promise<SystemInfo> {
    return normalizeSystemInfo(await this.run(server, credentials, "systemInfo"));
  }

  async listeningPorts(server: ServerRecord, credentials: ServerCredentials): Promise<ListeningPort[]> {
    return normalizeListeningPorts(await this.run(server, credentials, "ports"));
  }

  async processByPort(server: ServerRecord, credentials: ServerCredentials, port: number): Promise<PortProcessInfo | null> {
    const validPort = validatePort(port);
    return normalizePortProcess(await this.run(server, credentials, "processByPort", { port: String(validPort) }), validPort);
  }

  async listProcesses(server: ServerRecord, credentials: ServerCredentials, options: ProcessQuery = {}): Promise<ProcessInfo[]> {
    const query = normalizeProcessQuery(options);
    const processes = normalizeProcesses(await this.run(server, credentials, "processes", { sortBy: query.sortBy }));
    return applyProcessQuery(processes, query);
  }

  async diskUsage(server: ServerRecord, credentials: ServerCredentials): Promise<DiskUsageEntry[]> {
    return normalizeDiskUsage(await this.run(server, credentials, "diskUsage"));
  }

  async tailLog(server: ServerRecord, credentials: ServerCredentials, query: LogTailQuery): Promise<LogTail> {
    const logQuery = normalizeLogQuery(query);
    if (logQuery.kind !== "eventlog") throw new Error("El conector WinRM solo admite registros de eventos");
    return normalizeLogTail(
      await this.run(server, credentials, "tailLog", {
        logName: logQuery.value,
        lines: String(logQuery.lines),
        ...(logQuery.level ? { level: logQuery.level } : {}),
        ...(logQuery.since ? { since: logQuery.since } : {}),
      }),
      `eventlog:${logQuery.value}`,
      logQuery.lines,
    );
  }

  async searchLogs(server: ServerRecord, credentials: ServerCredentials, query: LogSearchQuery): Promise<LogSearchResult> {
    const parsed = normalizeSearchQuery(query);
    if (parsed.kind !== "eventlog") throw new Error("El conector WinRM solo admite registros de eventos");
    validateSearchPattern(parsed.pattern);
    return normalizeLogSearch(
      await this.run(server, credentials, "searchLogs", {
        logName: parsed.value,
        pattern: parsed.pattern,
        lines: String(parsed.lines),
        maxMatches: String(parsed.maxMatches),
        ...(parsed.level ? { level: parsed.level } : {}),
        ...(parsed.since ? { since: parsed.since } : {}),
      }),
      `eventlog:${parsed.value}`,
      parsed.pattern,
      parsed.maxMatches,
    );
  }

  async logSources(server: ServerRecord, credentials: ServerCredentials): Promise<LogSources> {
    return normalizeLogSources(await this.run(server, credentials, "logSources"));
  }

  async systemUsers(server: ServerRecord, credentials: ServerCredentials): Promise<SystemAccounts> {
    return normalizeSystemAccounts(await this.run(server, credentials, "users"));
  }

  async networkInfo(server: ServerRecord, credentials: ServerCredentials): Promise<NetworkInfo> {
    return normalizeNetworkInfo(await this.run(server, credentials, "network"));
  }

  async networkProbe(server: ServerRecord, credentials: ServerCredentials, request: { mode: "ping" | "dns" | "tcp" | "traceroute"; target: string; port?: number }): Promise<NetworkProbeResult> {
    const query = validateNetworkProbe(request);
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "networkProbe", {
      mode: query.mode,
      target: query.target,
      ...(query.port !== null ? { port: query.port } : {}),
    }), {});
    const addresses = Array.isArray(result.addresses) ? result.addresses.map(String).slice(0, 20) : [];
    const hops = Array.isArray(result.hops) ? result.hops.map((value) => String(value).slice(0, 200)).slice(0, 20) : [];
    return {
      mode: query.mode,
      target: query.target,
      port: query.port,
      success: result.success === true || String(result.success).toLowerCase() === "true",
      addresses,
      ...(query.mode === "traceroute" ? { hops } : {}),
      summary: String(result.summary ?? (result.success ? "Comprobación correcta" : "Comprobación sin respuesta")).slice(0, 200),
    };
  }

  async exportEventLog(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: {
      logName: "Application" | "System" | "Security";
      level?: WindowsEventLogLevel;
      since?: string;
      maxEvents: number;
      format: "jsonl" | "csv";
    },
  ): Promise<WindowsEventLogExport> {
    if (!["Application", "System", "Security"].includes(request.logName)) throw new Error("El registro de eventos no está permitido");
    if (request.level !== undefined && !["critical", "error", "warning", "info", "debug"].includes(request.level)) throw new Error("El nivel de evento no es válido");
    if (!Number.isInteger(request.maxEvents) || request.maxEvents < 1 || request.maxEvents > 100) throw new Error("El máximo de eventos debe estar entre 1 y 100");
    if (request.format !== "jsonl" && request.format !== "csv") throw new Error("El formato de exportación no es válido");
    if (request.since !== undefined && Number.isNaN(Date.parse(request.since))) throw new Error("La fecha desde no es válida");
    const result = asObject<Record<string, unknown>>(await this.run(server, credentials, "exportEventLog", {
      logName: request.logName,
      level: request.level ?? null,
      since: request.since ?? null,
      maxEvents: request.maxEvents,
      format: request.format,
    }), {});
    let content = typeof result.content === "string" ? result.content : "";
    let truncated = result.truncated === true || String(result.truncated).toLowerCase() === "true";
    if (content.length > 131_072) {
      content = content.slice(0, 131_072);
      truncated = true;
    }
    const lineCount = Number(result.lineCount);
    return {
      supported: result.supported === true || String(result.supported).toLowerCase() === "true",
      source: result.source === null || result.source === undefined || result.source === "" ? null : String(result.source).slice(0, 100),
      format: request.format,
      lineCount: Number.isFinite(lineCount) ? Math.max(0, Math.min(100, Math.round(lineCount))) : 0,
      truncated,
      content,
    };
  }

  async listDirectory(server: ServerRecord, credentials: ServerCredentials, request: RemotePathRequest & { limit: number }): Promise<RemoteDirectoryListing> {
    return normalizeDirectoryListing(await this.run(server, credentials, "listDirectory", { root: request.root, path: request.path, limit: request.limit }), request.path, request.limit);
  }

  async readTextFile(server: ServerRecord, credentials: ServerCredentials, request: RemotePathRequest & { maxBytes: number }): Promise<RemoteTextFile> {
    const maxBytes = Math.min(Math.max(1, request.maxBytes), MAX_TEXT_BYTES);
    return normalizeTextFile(await this.run(server, credentials, "readTextFile", { root: request.root, path: request.path, maxBytes }), request.path, maxBytes);
  }

  async searchFiles(server: ServerRecord, credentials: ServerCredentials, request: RemoteFileSearchRequest): Promise<RemoteFileSearchResult> {
    const pattern = validateSearchPattern(request.pattern);
    return normalizeFileSearch(
      await this.run(server, credentials, "searchFiles", { root: request.root, path: request.path, pattern }),
      request.path,
      pattern,
      request.maxResults,
    );
  }

  async folderUsage(server: ServerRecord, credentials: ServerCredentials, request: RemotePathRequest): Promise<FolderUsage> {
    return normalizeFolderUsage(await this.run(server, credentials, "folderUsage", { root: request.root, path: request.path }), request.path);
  }

  async getPermissions(server: ServerRecord, credentials: ServerCredentials, request: RemotePathRequest): Promise<FilePermissionInfo> {
    const result = asObject<Partial<FilePermissionInfo>>(await this.run(server, credentials, "getPermissions", { root: request.root, path: request.path }), {});
    return {
      path: result.path ?? request.path,
      owner: result.owner ?? null,
      group: result.group ?? null,
      mode: result.mode ?? null,
      acl: Array.isArray(result.acl) ? result.acl.map(String).slice(0, 50) : [],
    };
  }

  async listShares(server: ServerRecord, credentials: ServerCredentials): Promise<SharedFolderInfo[]> {
    return asArray<SharedFolderInfo>(await this.run(server, credentials, "listShares"));
  }

  async createFolder(server: ServerRecord, credentials: ServerCredentials, request: CreateFolderRequest): Promise<FileOperationResult> {
    const result = asObject<Partial<FileOperationResult>>(await this.run(server, credentials, "createFolder", { root: request.root, path: request.path }), {});
    return { path: result.path ?? request.path, summary: result.summary ?? "Carpeta creada" };
  }

  async writeTextFile(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { content: string; overwrite: boolean },
  ): Promise<FileOperationResult> {
    if (typeof request.content !== "string" || typeof request.overwrite !== "boolean") throw new Error("Los parámetros de escritura de archivo no son válidos");
    const result = asObject<Partial<FileOperationResult>>(await this.run(server, credentials, "writeTextFile", {
      root: request.root,
      path: request.path,
      content: request.content,
      overwrite: request.overwrite,
    }), {});
    return { path: result.path ?? request.path, summary: result.summary ?? "Archivo de texto escrito" };
  }

  async copyPath(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { destination: string; overwrite: boolean },
  ): Promise<FileOperationResult> {
    if (typeof request.destination !== "string" || request.destination.length === 0 || typeof request.overwrite !== "boolean") {
      throw new Error("Los parámetros de copia de ruta no son válidos");
    }
    const result = asObject<Partial<FileOperationResult>>(await this.run(server, credentials, "copyPath", {
      root: request.root,
      path: request.path,
      destination: request.destination,
      overwrite: request.overwrite,
    }), {});
    return { path: result.path ?? request.destination, summary: result.summary ?? "Ruta copiada" };
  }

  async movePath(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { destination: string; overwrite: boolean },
  ): Promise<FileOperationResult> {
    if (typeof request.destination !== "string" || request.destination.length === 0 || typeof request.overwrite !== "boolean") {
      throw new Error("Los parámetros de movimiento de ruta no son válidos");
    }
    const result = asObject<Partial<FileOperationResult>>(await this.run(server, credentials, "movePath", {
      root: request.root,
      path: request.path,
      destination: request.destination,
      overwrite: request.overwrite,
    }), {});
    return { path: result.path ?? request.destination, summary: result.summary ?? "Ruta movida" };
  }

  async deletePath(
    server: ServerRecord,
    credentials: ServerCredentials,
    request: RemotePathRequest & { recursive: boolean },
  ): Promise<FileOperationResult> {
    if (typeof request.recursive !== "boolean") throw new Error("Los parámetros de eliminación de ruta no son válidos");
    const result = asObject<Partial<FileOperationResult>>(await this.run(server, credentials, "deletePath", {
      root: request.root,
      path: request.path,
      recursive: request.recursive,
    }), {});
    return { path: result.path ?? request.path, summary: result.summary ?? "Ruta eliminada" };
  }

  async createSharedFolder(server: ServerRecord, credentials: ServerCredentials, request: CreateSharedFolderRequest): Promise<FileOperationResult> {
    const result = asObject<Partial<FileOperationResult>>(await this.run(server, credentials, "createSharedFolder", {
      root: request.root,
      path: request.path,
      shareName: request.shareName,
      principal: request.principal,
      access: request.access ?? "read",
    }), {});
    return { path: result.path ?? request.path, summary: result.summary ?? "Carpeta compartida creada" };
  }

  async setPermissions(server: ServerRecord, credentials: ServerCredentials, request: SetPermissionsRequest): Promise<FileOperationResult> {
    const result = asObject<Partial<FileOperationResult>>(await this.run(server, credentials, "setPermissions", {
      root: request.root,
      path: request.path,
      owner: request.owner,
      acl: request.acl ?? [],
      recursive: request.recursive === true,
    }), {});
    return { path: result.path ?? request.path, summary: result.summary ?? "Permisos actualizados" };
  }

  async listCertificates(server: ServerRecord, credentials: ServerCredentials): Promise<CertificateInfo[]> {
    return normalizeCertificates(await this.run(server, credentials, "listCertificates"));
  }

  async listPackages(server: ServerRecord, credentials: ServerCredentials, options: { filter?: string; limit: number }): Promise<PackageInfo[]> {
    const limit = Math.min(Math.max(1, options.limit), 200);
    return normalizePackages(await this.run(server, credentials, "listPackages"), options.filter, limit);
  }

  async pendingUpdates(server: ServerRecord, credentials: ServerCredentials): Promise<PackageUpdate[]> {
    return normalizePendingUpdates(await this.run(server, credentials, "pendingUpdates"));
  }

  async listFirewallRules(server: ServerRecord, credentials: ServerCredentials, limit: number): Promise<FirewallRuleInfo[]> {
    const resolved = Math.min(Math.max(1, limit), 200);
    return normalizeFirewallRules(await this.run(server, credentials, "listFirewallRules"), resolved);
  }

  async listScheduledTasks(server: ServerRecord, credentials: ServerCredentials, limit: number): Promise<ScheduledTaskInfo[]> {
    const resolved = Math.min(Math.max(1, limit), 200);
    return normalizeScheduledTasks(await this.run(server, credentials, "listScheduledTasks"), resolved);
  }

  async rebootRequired(server: ServerRecord, credentials: ServerCredentials): Promise<RebootStatus> {
    return normalizeRebootStatus(await this.run(server, credentials, "rebootRequired"));
  }

  async timeSync(server: ServerRecord, credentials: ServerCredentials): Promise<TimeSyncStatus> {
    return normalizeTimeSync(await this.run(server, credentials, "timeSync"));
  }

  async listConnections(server: ServerRecord, credentials: ServerCredentials, limit: number): Promise<NetworkConnectionInfo[]> {
    const resolved = Math.min(Math.max(1, limit), 200);
    return normalizeConnections(await this.run(server, credentials, "listConnections"), resolved);
  }
}
