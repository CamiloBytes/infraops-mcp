export const WINRM_SCRIPT_TASKS = String.raw`
  if ($mode -eq 'scheduledTaskState' -or $mode -eq 'scheduledTaskRunState') {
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
`;
