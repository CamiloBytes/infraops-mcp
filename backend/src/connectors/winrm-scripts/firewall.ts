export const WINRM_SCRIPT_FIREWALL = String.raw`
  if ($mode -eq 'firewallRuleExists') {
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
  }
`;
