import { spawn } from "node:child_process";
import type { HealthSnapshot, ServerCredentials, ServerRecord, ServiceAction, ServiceInfo } from "../types/domain.js";
import type { ServerConnector } from "../interfaces/server-connector.js";
import { config } from "../config.js";

type WinRmMode = "connection" | "health" | "services" | "service-action";

const powershell = String.raw`
$ErrorActionPreference = 'Stop'
$p = ConvertFrom-Json -InputObject $env:INFRAOPS_WINRM_PAYLOAD
$sec = ConvertTo-SecureString -String $p.password -AsPlainText -Force
$cred = [System.Management.Automation.PSCredential]::new($p.username, $sec)
$out = Invoke-Command -ComputerName $p.host -UseSSL -Port $p.port -Authentication Negotiate -Credential $cred -ArgumentList @($p.mode, $p.serviceName, $p.action) -ScriptBlock {
  param($mode, $serviceName, $action)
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
    Get-Service | Select-Object -First 100 | ForEach-Object { [pscustomobject]@{ name=$_.Name; state=$_.Status.ToString(); description=$_.DisplayName } }
  } elseif ($mode -eq 'service-action') {
    $service = Get-Service -Name $serviceName -ErrorAction Stop
    if ($action -eq 'start') { Start-Service -InputObject $service }
    elseif ($action -eq 'stop') { Stop-Service -InputObject $service -Force }
    elseif ($action -eq 'restart') { Restart-Service -InputObject $service -Force }
    "$action solicitado para $serviceName"
  }
}
if ($p.mode -eq 'services') {
  ConvertTo-Json -InputObject @($out | Where-Object { $null -ne $_ }) -Compress -Depth 4
} else {
  ConvertTo-Json -InputObject $out -Compress -Depth 4
}
`;

function runPowerShell<T>(server: ServerRecord, credentials: ServerCredentials, mode: WinRmMode, extra: Record<string, string> = {}): Promise<T> {
  if (!credentials.password) return Promise.reject(new Error("WinRM requiere una contraseña de cuenta de servicio"));
  const payload = JSON.stringify({
    host: server.host,
    port: server.port,
    username: credentials.username,
    password: credentials.password,
    mode,
    ...extra,
  });
  return new Promise((resolve, reject) => {
    const encoded = Buffer.from(powershell, "utf16le").toString("base64");
    const child = spawn(config.powershellBin, ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], {
      windowsHide: true,
      env: { ...process.env, INFRAOPS_WINRM_PAYLOAD: payload },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timeout = setTimeout(() => child.kill(), 25_000);
    child.stdout.on("data", (chunk: Buffer) => { stdout += chunk.toString("utf8"); });
    child.stderr.on("data", (chunk: Buffer) => { stderr += chunk.toString("utf8"); });
    child.on("error", (error) => { clearTimeout(timeout); reject(error); });
    child.on("close", (code) => {
      clearTimeout(timeout);
      if (code !== 0) { reject(new Error(stderr.slice(0, 500) || "Falló la conexión WinRM sobre TLS")); return; }
      try { resolve(JSON.parse(stdout.trim()) as T); }
      catch { reject(new Error("WinRM devolvió una respuesta no válida")); }
    });
  });
}

/** Acepta true directo o serializado (bool, "true", `[true]` o `{ value: true }`). */
function isConfirmedTrue(value: unknown): boolean {
  if (value === true) return true;
  if (typeof value === "string") return value.trim().toLowerCase() === "true";
  if (Array.isArray(value)) return value.some(isConfirmedTrue);
  if (value && typeof value === "object" && "value" in value) {
    return isConfirmedTrue((value as { value?: unknown }).value);
  }
  return false;
}

export class WinRmConnector implements ServerConnector {
  async checkConnection(server: ServerRecord, credentials: ServerCredentials): Promise<void> {
    const result = await runPowerShell<unknown>(server, credentials, "connection");
    if (!isConfirmedTrue(result)) {
      throw new Error(`WinRM no confirmó la conexión (respuesta: ${JSON.stringify(result).slice(0, 200)})`);
    }
  }

  health(server: ServerRecord, credentials: ServerCredentials): Promise<HealthSnapshot> {
    return runPowerShell<HealthSnapshot>(server, credentials, "health");
  }

  async listServices(server: ServerRecord, credentials: ServerCredentials): Promise<ServiceInfo[]> {
    const result = await runPowerShell<ServiceInfo[] | ServiceInfo>(server, credentials, "services");
    return Array.isArray(result) ? result : [result];
  }

  changeService(server: ServerRecord, credentials: ServerCredentials, serviceName: string, action: ServiceAction): Promise<string> {
    return runPowerShell<string>(server, credentials, "service-action", { serviceName, action });
  }
}
