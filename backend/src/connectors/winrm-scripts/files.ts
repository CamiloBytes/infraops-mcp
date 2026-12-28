export const WINRM_SCRIPT_FILES = String.raw`
  if ($mode -eq 'listDirectory') {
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
    if ($maxBytes -le 0 -or $maxBytes -gt 65536) { throw 'El límite de lectura no es válido' }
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
  }
`;
