export const WINRM_SCRIPT_CORE = String.raw`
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
  }
`;
