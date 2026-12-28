export const WINRM_SCRIPT_TRAILER = String.raw`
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
