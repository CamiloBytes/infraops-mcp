# Instalador de InfraOps — Windows (PowerShell)
# Soporta Ubuntu Server y Debian Server para Linux (ver install.sh)
# Modelo: global (todos los usuarios, requiere admin) o por usuario (sin permisos)

param(
  [Parameter(Mandatory=$false)]
  [string]$InstallMode = "user",      # "global" | "user"
  
  [Parameter(Mandatory=$false)]
  [string]$InstallDir = $null,        # Ruta de instalación (opcional)
  
  [Parameter(Mandatory=$false)]
  [switch]$Launch                    # Lanzar la app al terminar
)

$ErrorActionPreference = "Stop"

# --- Detectar rutas por defecto según el modelo ---
function Get-DefaultInstallDir {
  param([string]$Mode)
  if ($Mode -eq "global") {
    if (Test-Path "env:ProgramFiles") { return Join-Path $env:ProgramFiles "InfraOps" }
    return "C:\Program Files\InfraOps"
  } else {
    if (Test-Path "env:LOCALAPPDATA") { return Join-Path $env:LOCALAPPDATA "Programs\InfraOps" }
    return Join-Path $env:USERPROFILE "AppData\Local\Programs\InfraOps"
  }
}

# --- Determinar directorio de datos (runtime) ---
function Get-DataDir {
  param([string]$Mode, [string]$InstallDir)
  if ($Mode -eq "global") {
    if (Test-Path "env:ProgramData") { return Join-Path $env:ProgramData "InfraOps" }
    return "C:\ProgramData\InfraOps"
  } else {
    if (Test-Path "env:LOCALAPPDATA") { return Join-Path $env:LOCALAPPDATA "InfraOps" }
    return Join-Path $env:USERPROFILE "AppData\Local\InfraOps"
  }
}

Write-Host "==============================================" -ForegroundColor Cyan
Write-Host "   Instalador de InfraOps (Windows)" -ForegroundColor Cyan
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host ""

# Validar modo
if ($InstallMode -notin @("global","user")) {
  Write-Host "Error: InstallMode debe ser 'global' o 'user'." -ForegroundColor Red
  exit 1
}

# Si no se pasa ruta, usar por defecto
if (-not $InstallDir) {
  $InstallDir = Get-DefaultInstallDir -Mode $InstallMode
}
$DataDir = Get-DataDir -Mode $InstallMode -InstallDir $InstallDir

Write-Host "Modo de instalación: $InstallMode" -ForegroundColor Yellow
Write-Host "Directorio de instalación: $InstallDir" -ForegroundColor Yellow
Write-Host "Directorio de datos: $DataDir" -ForegroundColor Yellow
Write-Host ""

# --- Detectar el runtime portable (carpeta 'runtime' junto a este script) ---
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RuntimeSource = Join-Path $ScriptDir "runtime"

if (-not (Test-Path $RuntimeSource)) {
  Write-Host "Error: No se encontró la carpeta 'runtime' junto al instalador." -ForegroundColor Red
  Write-Host "Ejecute primero el empaquetado del runtime." -ForegroundColor Red
  exit 1
}

# --- Crear directorios ---
if (-not (Test-Path $InstallDir)) {
  New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}
if (-not (Test-Path $DataDir)) {
  New-Item -ItemType Directory -Path $DataDir -Force
}

# --- Copiar runtime portable con robocopy (soporta rutas > 260 caracteres) ---
Write-Host "Copiando archivos a $InstallDir (robocopy)..." -ForegroundColor Cyan
$roboLog = Join-Path $env:TEMP "infraops-robocopy.log"
& robocopy $RuntimeSource $InstallDir /E /NFL /NDL /NJH /NJS /NP /R:2 /W:1 /LOG:$roboLog | Out-Null
$roboCode = $LASTEXITCODE
if ($roboCode -ge 8) {
  Write-Host "Error al copiar archivos (robocopy código $roboCode). Revisa $roboLog" -ForegroundColor Red
  if (Test-Path $roboLog) { Get-Content $roboLog | Select-Object -Last 20 | Write-Host }
  exit 1
}
Write-Host "Copia completada (robocopy código $roboCode)." -ForegroundColor Green

# --- Configurar variables de entorno de ejecución (ambos modos) ---
# NODE_ENV=development permite abrir el asistente HTTP antes de tener certificado.
# Una vez instalado, el asistente fija la URL HTTPS y el certificado en config.json.
$envFile = Join-Path $InstallDir "infraops.env"
$envLines = @()
if ($InstallMode -eq "global") {
  # En instalaciones globales, fijar INFRAOPS_RUNTIME_DIR al directorio de datos
  $envLines += "INFRAOPS_RUNTIME_DIR=$DataDir"
}
$envLines += "NODE_ENV=development"
$envLines += "PORT=3000"
$envLines += "BIND_HOST=0.0.0.0"
# UTF-8 SIN BOM: el .bat lee la primera línea con for /f y un BOM rompería la variable.
[System.IO.File]::WriteAllLines($envFile, $envLines, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Archivo de entorno creado: $envFile" -ForegroundColor Green

# --- Crear acceso directo en Escritorio (solo si hay escritorio; Server Core no tiene) ---
$Desktop = [Environment]::GetFolderPath("Desktop")
if ($Desktop -and (Test-Path $Desktop)) {
  try {
    $ShortcutPath = Join-Path $Desktop "InfraOps.lnk"
    $WshShell = New-Object -ComObject WScript.Shell
    $Shortcut = $WshShell.CreateShortcut($ShortcutPath)
    $Shortcut.TargetPath = Join-Path $InstallDir "start.bat"
    $Shortcut.WorkingDirectory = $InstallDir
    $Shortcut.Description = "Iniciar InfraOps"
    $Shortcut.Save()
    Write-Host "Acceso directo creado en Escritorio." -ForegroundColor Green
  } catch {
    Write-Host "No se pudo crear el acceso directo (se omite): $($_.Exception.Message)" -ForegroundColor Yellow
  }
} else {
  Write-Host "Sin escritorio (p. ej. Server Core): se omite el acceso directo." -ForegroundColor Yellow
}

# --- Mostrar instrucciones ---
Write-Host ""
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host "   Instalación completada" -ForegroundColor Cyan
Write-Host "==============================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Para iniciar InfraOps:" -ForegroundColor Yellow
Write-Host "  Doble clic en el acceso directo 'InfraOps' en el Escritorio" -ForegroundColor White
Write-Host "  O ejecute: $InstallDir\start.bat" -ForegroundColor White
Write-Host ""
Write-Host "La primera vez se abrirá el asistente de configuración en:" -ForegroundColor Yellow
Write-Host "  http://localhost:3000  (o http://<IP-del-servidor>:3000 desde otro equipo)" -ForegroundColor White
Write-Host ""
Write-Host "Los datos se guardan en: $DataDir" -ForegroundColor White
Write-Host ""

if ($Launch) {
  Write-Host "Iniciando InfraOps..." -ForegroundColor Cyan
  Start-Process -FilePath (Join-Path $InstallDir "start.bat") -WorkingDirectory $InstallDir
}
