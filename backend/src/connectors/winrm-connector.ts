import { spawn } from "node:child_process";
import type { HealthSnapshot, ServerCredentials, ServerRecord, ServiceAction, ServiceInfo } from "../types/domain.js";
import type { DiskUsageEntry, ListeningPort, NetworkInfo, PortProcessInfo, ProcessInfo, ProcessQuery, ServerConnector, ServerDiagnosticsConnector, SystemAccounts, SystemInfo } from "../interfaces/server-connector.js";
import { config } from "../config.js";
import {
  applyProcessQuery,
  normalizeDiskUsage,
  normalizeListeningPorts,
  normalizeNetworkInfo,
  normalizePortProcess,
  normalizeProcesses,
  normalizeProcessQuery,
  normalizeSystemAccounts,
  normalizeSystemInfo,
  validatePort,
} from "./diagnostic-parsers.js";

type WinRmMode = "connection" | "health" | "services" | "service-action" | "systemInfo" | "ports" | "processByPort" | "processes" | "diskUsage" | "users" | "network";

export type PowerShellRunner = (server: ServerRecord, credentials: ServerCredentials, mode: WinRmMode, extra?: Record<string, string>) => Promise<unknown>;

const MAX_WINRM_OUTPUT_BYTES = 256 * 1024;

const powershell = String.raw`
$ErrorActionPreference = 'Stop'
$p = ConvertFrom-Json -InputObject $env:INFRAOPS_WINRM_PAYLOAD
$sec = ConvertTo-SecureString -String $p.password -AsPlainText -Force
$cred = [System.Management.Automation.PSCredential]::new($p.username, $sec)
$out = Invoke-Command -ComputerName $p.host -UseSSL -Port $p.port -Authentication Negotiate -Credential $cred -ArgumentList @($p.mode, $p.serviceName, $p.action, $p.port, $p.sortBy) -ScriptBlock {
  param($mode, $serviceName, $action, $port, $sortBy)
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
    $portNumber = [int]$port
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
    $perf = @(Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne '_Total' -and $_.Name -ne 'Idle' })
    if ($perf.Count -gt 0) {
      $sortProperty = if ($sortBy -eq 'memory') { 'WorkingSetPrivate' } else { 'PercentProcessorTime' }
      @($perf | Sort-Object -Property $sortProperty -Descending | Select-Object -First 200 | ForEach-Object {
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
      $fallbackSort = if ($sortBy -eq 'memory') { 'WorkingSet64' } else { 'CPU' }
      @(Get-Process -ErrorAction SilentlyContinue | Sort-Object -Property $fallbackSort -Descending | Select-Object -First 200 | ForEach-Object {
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
  }
}
if ($null -eq $out) {
  'null'
} elseif ($p.mode -in @('services', 'ports', 'processes', 'diskUsage')) {
  ConvertTo-Json -InputObject @($out | Where-Object { $null -ne $_ }) -Compress -Depth 4
} else {
  ConvertTo-Json -InputObject $out -Compress -Depth 4
}
`;

const encodedPowershell = Buffer.from(powershell, "utf16le").toString("base64");

function runPowerShell(server: ServerRecord, credentials: ServerCredentials, mode: WinRmMode, extra: Record<string, string> = {}): Promise<unknown> {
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
    const child = spawn(config.powershellBin, ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodedPowershell], {
      windowsHide: true,
      env: { ...process.env, INFRAOPS_WINRM_PAYLOAD: payload },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let outputBytes = 0;
    let settled = false;
    const finish = (error: Error | null, value?: unknown) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      if (error) reject(error);
      else resolve(value);
    };
    const timeout = setTimeout(() => {
      child.kill();
      finish(new Error("La conexión WinRM excedió el tiempo límite"));
    }, 25_000);
    const acceptOutput = (chunk: Buffer, target: "stdout" | "stderr"): boolean => {
      outputBytes += chunk.length;
      if (outputBytes > MAX_WINRM_OUTPUT_BYTES) {
        child.kill();
        finish(new Error("La respuesta WinRM superó el tamaño permitido"));
        return false;
      }
      if (target === "stdout") stdout += chunk.toString("utf8");
      else stderr += chunk.toString("utf8");
      return true;
    };
    child.stdout.on("data", (chunk: Buffer) => { acceptOutput(chunk, "stdout"); });
    child.stderr.on("data", (chunk: Buffer) => { acceptOutput(chunk, "stderr"); });
    child.on("error", (error) => { finish(error); });
    child.on("close", (code) => {
      if (settled) return;
      if (code !== 0) { finish(new Error(stderr.slice(0, 500) || "Falló la conexión WinRM sobre TLS")); return; }
      try { finish(null, JSON.parse(stdout.trim()) as unknown); }
      catch { finish(new Error("WinRM devolvió una respuesta no válida")); }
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

export class WinRmConnector implements ServerConnector, ServerDiagnosticsConnector {
  constructor(private readonly run: PowerShellRunner = (server, credentials, mode, extra) => runPowerShell(server, credentials, mode, extra)) {}

  async checkConnection(server: ServerRecord, credentials: ServerCredentials): Promise<void> {
    const result = await this.run(server, credentials, "connection");
    if (!isConfirmedTrue(result)) {
      throw new Error(`WinRM no confirmó la conexión (respuesta: ${JSON.stringify(result).slice(0, 200)})`);
    }
  }

  health(server: ServerRecord, credentials: ServerCredentials): Promise<HealthSnapshot> {
    return this.run(server, credentials, "health") as Promise<HealthSnapshot>;
  }

  async listServices(server: ServerRecord, credentials: ServerCredentials): Promise<ServiceInfo[]> {
    const result = await this.run(server, credentials, "services") as ServiceInfo[] | ServiceInfo;
    return Array.isArray(result) ? result : [result];
  }

  changeService(server: ServerRecord, credentials: ServerCredentials, serviceName: string, action: ServiceAction): Promise<string> {
    return this.run(server, credentials, "service-action", { serviceName, action }) as Promise<string>;
  }

  async systemInfo(server: ServerRecord, credentials: ServerCredentials): Promise<SystemInfo> {
    return normalizeSystemInfo(await this.run(server, credentials, "systemInfo"));
  }

  async listeningPorts(server: ServerRecord, credentials: ServerCredentials): Promise<ListeningPort[]> {
    return normalizeListeningPorts(await this.run(server, credentials, "ports"));
  }

  async processByPort(server: ServerRecord, credentials: ServerCredentials, port: number): Promise<PortProcessInfo | null> {
    const validPort = validatePort(port);
    return normalizePortProcess(await this.run(server, credentials, "processByPort", { port: String(validPort) }), validPort);
  }

  async listProcesses(server: ServerRecord, credentials: ServerCredentials, options: ProcessQuery = {}): Promise<ProcessInfo[]> {
    const query = normalizeProcessQuery(options);
    const processes = normalizeProcesses(await this.run(server, credentials, "processes", { sortBy: query.sortBy }));
    return applyProcessQuery(processes, query);
  }

  async diskUsage(server: ServerRecord, credentials: ServerCredentials): Promise<DiskUsageEntry[]> {
    return normalizeDiskUsage(await this.run(server, credentials, "diskUsage"));
  }

  async systemUsers(server: ServerRecord, credentials: ServerCredentials): Promise<SystemAccounts> {
    return normalizeSystemAccounts(await this.run(server, credentials, "users"));
  }

  async networkInfo(server: ServerRecord, credentials: ServerCredentials): Promise<NetworkInfo> {
    return normalizeNetworkInfo(await this.run(server, credentials, "network"));
  }
}
