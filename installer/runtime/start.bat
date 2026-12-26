@echo off
setlocal

:: Directorio donde está este script
set "APP_DIR=%~dp0"

:: Variable de entorno para datos (se sobrescribe con infraops.env si existe)
if exist "%APP_DIR%\infraops.env" (
    for /f "usebackq tokens=* delims=" %%a in ("%APP_DIR%\infraops.env") do set "%%a"
)

:: Puerto por defecto
if not defined PORT set PORT=3000
if not defined BIND_HOST set BIND_HOST=127.0.0.1
if not defined NODE_ENV set NODE_ENV=development

:: Buscar node.exe (embebido o del sistema)
if exist "%APP_DIR%\node\node.exe" (
    set "NODE=%APP_DIR%\node\node.exe"
) else (
    set "NODE=node"
)

echo InfraOps iniciándose en %BIND_HOST%:%PORT%...
echo Abra http://localhost:%PORT% en su navegador.
echo.

"%NODE%" "%APP_DIR%\backend\dist\index.js"
endlocal
