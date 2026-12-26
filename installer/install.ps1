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

# --- Copiar runtime portable ---
Write-Host "Copiando archivos a $InstallDir..." -ForegroundColor Cyan
Copy-Item -Path (Join-Path $RuntimeSource "*") -Destination $InstallDir -Recurse -Force

# --- Configurar variable de entorno para datos (global) ---
if ($InstallMode -eq "global") {
  # En instalaciones globales, fijar INFRAOPS_RUNTIME_DIR al directorio de datos
  $envFile = Join-Path $InstallDir "infraops.env"
  @"
INFRAOPS_RUNTIME_DIR=$DataDir
NODE_ENV=production
PORT=3000
BIND_HOST=0.0.0.0
"@ | Set-Content -Path $envFile -Encoding utf8
  Write-Host "Archivo de entorno creado: $envFile" -ForegroundColor Green
}

# --- Crear acceso directo en Escritorio ---
$Desktop = [Environment]::GetFolderPath("Desktop")
$ShortcutPath = Join-Path $Desktop "InfraOps.lnk"
$WshShell = New-Object -ComObject WScript.Shell
$Shortcut = $WshShell.CreateShortcut($ShortcutPath)
$Shortcut.TargetPath = Join-Path $InstallDir "start.bat"
$Shortcut.WorkingDirectory = $InstallDir
$Shortcut.Description = "Iniciar InfraOps"
$Shortcut.Save()
Write-Host "Acceso directo creado en Escritorio." -ForegroundColor Green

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
Write-Host "  http://127.0.0.1:3000" -ForegroundColor White
Write-Host ""
Write-Host "Los datos se guardan en: $DataDir" -ForegroundColor White
Write-Host ""

if ($Launch) {
  Write-Host "Iniciando InfraOps..." -ForegroundColor Cyan
  Start-Process -FilePath (Join-Path $InstallDir "start.bat") -WorkingDirectory $InstallDir
}
