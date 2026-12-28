export const WINRM_SCRIPT_IIS = String.raw`
  if ($mode -eq 'iisSiteState' -or $mode -eq 'setIisSiteState') {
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
  }
`;
