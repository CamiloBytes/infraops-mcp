export const WINRM_SCRIPT_HEADER = String.raw`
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
`;
