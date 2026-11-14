param(
    [Parameter(Mandatory=$true)][string]$ApiUrl,
    [Parameter(Mandatory=$true)][string]$TokenFile
)
$ErrorActionPreference = 'Stop'
if (-not $ApiUrl.StartsWith('https://')) {
    throw 'O agente exige HTTPS com certificado válido.'
}
# O arquivo deve ser legível apenas por SYSTEM/conta do agente e administradores.
$agentToken = (Get-Content -LiteralPath $TokenFile -Raw).Trim()
if (-not $agentToken) { throw 'Arquivo de token vazio.' }
$cpu = Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average
$os = Get-CimInstance Win32_OperatingSystem
$computer = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$processor = Get-CimInstance Win32_Processor | Select-Object -First 1
$inventory = @{
    hostname = $env:COMPUTERNAME
    serial_number = [string]$bios.SerialNumber
    os_name = [string]$os.Caption
    os_version = [string]$os.Version
    manufacturer = [string]$computer.Manufacturer
    model = [string]$computer.Model
    total_memory_bytes = [long]$computer.TotalPhysicalMemory
    cpu_name = [string]$processor.Name
}
Invoke-RestMethod -Method Post -Uri ($ApiUrl.TrimEnd('/') + '/api/v1/agent/inventory') `
    -Headers @{ Authorization = "Bearer $agentToken" } -ContentType 'application/json' `
    -Body ($inventory | ConvertTo-Json -Compress) -TimeoutSec 20 | Out-Null
$disks = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Where-Object { $_.Size -gt 0 }
$diskUsage = $disks | ForEach-Object { 100 * (1 - $_.FreeSpace / $_.Size) } | Measure-Object -Maximum
$values = @{
    memory_percent = [Math]::Round(100 * (1 - $os.FreePhysicalMemory / $os.TotalVisibleMemorySize), 2)
    uptime_seconds = [Math]::Max(0, ((Get-Date) - $os.LastBootUpTime).TotalSeconds)
}
if ($null -ne $cpu.Average) { $values.cpu_percent = [Math]::Round($cpu.Average, 2) }
if ($null -ne $diskUsage.Maximum) { $values.disk_percent = [Math]::Round($diskUsage.Maximum, 2) }
Invoke-RestMethod -Method Post -Uri ($ApiUrl.TrimEnd('/') + '/api/v1/agent/telemetry') `
    -Headers @{ Authorization = "Bearer $agentToken" } -ContentType 'application/json' `
    -Body ($values | ConvertTo-Json -Compress) -TimeoutSec 20 | Out-Null
