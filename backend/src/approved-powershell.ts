import { createHash } from "node:crypto";
import { z } from "zod";

export interface ApprovedPowerShellScript {
  id: string;
  version: number;
  title: string;
  description: string;
  permission: "servers:diagnostics:read";
  timeoutMs: number;
  maxOutputBytes: number;
  schema: z.ZodType;
  script: string;
  scriptHash: string;
  signature: string;
  approvedByRole: "root";
  approvedAt: string;
}

function defineApprovedScript(input: Omit<ApprovedPowerShellScript, "scriptHash" | "signature" | "approvedByRole" | "approvedAt">): ApprovedPowerShellScript {
  const scriptHash = createHash("sha256").update(input.script).digest("hex");
  const signature = `sha256:${createHash("sha256").update(`${input.id}:${input.version}:${scriptHash}`).digest("hex")}`;
  return Object.freeze({
    ...input,
    scriptHash,
    signature,
    approvedByRole: "root" as const,
    approvedAt: "2026-12-28T00:00:00.000Z",
  });
}

const scripts: readonly ApprovedPowerShellScript[] = Object.freeze([
  defineApprovedScript({
    id: "windows.service.dependencies",
    version: 1,
    title: "Dependencias de servicio Windows",
    description: "Consulta un servicio por nombre y devuelve estado, modo de inicio, servicios requeridos y servicios dependientes.",
    permission: "servers:diagnostics:read",
    timeoutMs: 15_000,
    maxOutputBytes: 32_768,
    schema: z.object({
      serviceName: z.string().trim().min(1).max(128)
        .regex(/^[A-Za-z0-9_.@$() -]+$/, "El nombre del servicio contiene caracteres no permitidos."),
    }).strict(),
    script: String.raw`param($params)
$name = [string]$params.serviceName
$service = Get-Service -Name $name -ErrorAction Stop
$cim = Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.Name -eq $service.Name } | Select-Object -First 1
[pscustomobject]@{
  serviceName = [string]$service.Name
  displayName = [string]$service.DisplayName
  status = $(if ($cim) { [string]$cim.State } else { [string]$service.Status })
  startMode = $(if ($cim) { [string]$cim.StartMode } else { $null })
  requiredServices = @($service.ServicesDependedOn | ForEach-Object { [string]$_.Name })
  dependentServices = @($service.DependentServices | ForEach-Object { [string]$_.Name })
}`,
  }),
  defineApprovedScript({
    id: "windows.network.proxy",
    version: 1,
    title: "Configuración de proxy Windows",
    description: "Consulta el proxy de WinHTTP, la configuración de WinINet del usuario y variables de entorno de proxy.",
    permission: "servers:diagnostics:read",
    timeoutMs: 15_000,
    maxOutputBytes: 16_384,
    schema: z.object({}).strict(),
    script: String.raw`param($params)
$winHttp = @()
$oemCodePage = 437
try {
  $codePageValue = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage' -Name 'OEMCP' -ErrorAction SilentlyContinue).OEMCP
  if ($codePageValue) { $oemCodePage = [int]$codePageValue }
} catch {}
if (-not $oemCodePage) {
  try { $oemCodePage = [int][System.Globalization.CultureInfo]::InstalledUICulture.TextInfo.OEMCodePage } catch {}
}
$oemEncoding = $null
try { $oemEncoding = [System.Text.Encoding]::GetEncoding([int]$oemCodePage) } catch { $oemEncoding = [System.Text.Encoding]::Default }
try {
  $startInfo = New-Object System.Diagnostics.ProcessStartInfo
  $startInfo.FileName = (Join-Path $env:SystemRoot 'System32\netsh.exe')
  $startInfo.Arguments = 'winhttp show proxy'
  $startInfo.UseShellExecute = $false
  $startInfo.RedirectStandardOutput = $true
  $startInfo.RedirectStandardError = $true
  $startInfo.CreateNoWindow = $true
  $startInfo.StandardOutputEncoding = $oemEncoding
  $startInfo.StandardErrorEncoding = $oemEncoding
  $process = [System.Diagnostics.Process]::Start($startInfo)
  $stdoutText = $process.StandardOutput.ReadToEnd()
  $process.WaitForExit()
  if ($stdoutText) { $winHttp = @($stdoutText -split '\r?\n' | Where-Object { $_.Trim() -ne '' }) }
} catch { $winHttp = @() }
$inet = $null
try { $inet = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue } catch { $inet = $null }
[pscustomobject]@{
  winHttp = (($winHttp -join [Environment]::NewLine).Trim())
  winInet = [pscustomobject]@{
    enabled = $(if ($inet) { [bool]$inet.ProxyEnable } else { $false })
    server = $(if ($inet -and $inet.ProxyServer) { [string]$inet.ProxyServer } else { $null })
    override = $(if ($inet -and $inet.ProxyOverride) { [string]$inet.ProxyOverride } else { $null })
    autoConfigUrl = $(if ($inet -and $inet.AutoConfigURL) { [string]$inet.AutoConfigURL } else { $null })
  }
  environment = [pscustomobject]@{
    httpProxy = $(if ($env:HTTP_PROXY) { [string]$env:HTTP_PROXY } else { $null })
    httpsProxy = $(if ($env:HTTPS_PROXY) { [string]$env:HTTPS_PROXY } else { $null })
    noProxy = $(if ($env:NO_PROXY) { [string]$env:NO_PROXY } else { $null })
  }
}`,
  }),
  defineApprovedScript({
    id: "windows.performance.snapshot",
    version: 1,
    title: "Instantánea de rendimiento Windows",
    description: "Devuelve uptime, carga de CPU, memoria libre/total y los procesos con mayor memoria de trabajo.",
    permission: "servers:diagnostics:read",
    timeoutMs: 20_000,
    maxOutputBytes: 32_768,
    schema: z.object({
      topProcesses: z.number().int().min(1).max(20).default(5),
    }).strict(),
    script: String.raw`param($params)
$topCount = 5
if ($params -and $null -ne $params.topProcesses) { $topCount = [int]$params.topProcesses }
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
$cpuMeasure = @(Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Measure-Object -Property LoadPercentage -Average)
$cpuAverage = if ($cpuMeasure.Count -gt 0 -and $null -ne $cpuMeasure[0].Average) { [double]$cpuMeasure[0].Average } else { $null }
$top = @(Get-Process -ErrorAction SilentlyContinue | Sort-Object -Property WorkingSet64 -Descending | Select-Object -First $topCount | ForEach-Object {
  [pscustomobject]@{
    name = [string]$_.ProcessName
    id = [int]$_.Id
    workingSetBytes = [int64]$_.WorkingSet64
    cpuSeconds = $(if ($null -ne $_.CPU) { [double]$_.CPU } else { $null })
  }
})
[pscustomobject]@{
  capturedAt = (Get-Date).ToUniversalTime().ToString('o')
  uptimeSeconds = [int64]((Get-Date) - $os.LastBootUpTime).TotalSeconds
  logicalProcessors = [int]$env:NUMBER_OF_PROCESSORS
  cpuLoadPercent = $cpuAverage
  totalMemoryBytes = [int64]$os.TotalVisibleMemorySize * 1024
  freeMemoryBytes = [int64]$os.FreePhysicalMemory * 1024
  topProcesses = $top
}`,
  }),
]);

export const APPROVED_POWERSHELL_SCRIPTS = scripts;

export function getApprovedPowerShellScript(id: string): ApprovedPowerShellScript | null {
  return scripts.find((script) => script.id === id) ?? null;
}

export function parseApprovedPowerShellParams(script: ApprovedPowerShellScript, raw: unknown): { success: true; params: Record<string, unknown> } | { success: false; message: string } {
  const parsed = script.schema.safeParse(raw ?? {});
  if (!parsed.success) {
    return { success: false, message: parsed.error.issues[0]?.message ?? "Parámetros del script aprobado no válidos" };
  }
  return { success: true, params: parsed.data as Record<string, unknown> };
}

export function approvedPowerShellScriptMetadata(script: ApprovedPowerShellScript) {
  return {
    id: script.id,
    version: script.version,
    title: script.title,
    description: script.description,
    permission: script.permission,
    timeoutMs: script.timeoutMs,
    maxOutputBytes: script.maxOutputBytes,
    scriptHash: script.scriptHash,
    signature: script.signature,
    approvedByRole: script.approvedByRole,
    approvedAt: script.approvedAt,
    paramsSchema: z.toJSONSchema(script.schema, { io: "input" }) as Record<string, unknown>,
  };
}

export const approvedPowerShellCatalogIntegrity = {
  algorithm: "sha256" as const,
  digest: createHash("sha256")
    .update(JSON.stringify(scripts.map((script) => ({
      id: script.id,
      version: script.version,
      scriptHash: script.scriptHash,
      signature: script.signature,
    }))))
    .digest("hex"),
};
