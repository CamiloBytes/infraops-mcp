export const WINRM_SCRIPT_WINDOWS = String.raw`
  if ($mode -eq 'windowsDetails') {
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
  $supported = $false
  if ($null -ne (Get-Command Checkpoint-Computer -ErrorAction SilentlyContinue)) {
    try {
      $restoreOs = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
      $supported = ([int]$restoreOs.ProductType -eq 1)
    } catch { $supported = $false }
  }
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
  }
`;
