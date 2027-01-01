<#
.SYNOPSIS
  Read-only Windows host security posture collector for controlled IOMMU/VT-d A/B experiments.

.DESCRIPTION
  Records OS, CPU, BIOS, Secure Boot, VBS/HVCI (DeviceGuard), Kernel DMA Protection
  (via msinfo32 report), and enumerated PCIe devices into a reproducible JSON artifact.
  Makes zero system modifications.

.EXAMPLE
  .\experiments\capture_host_posture.ps1 -Condition iommu_off -OutPath results\dma\posture_off.json
#>

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("iommu_off", "iommu_on")]
    [string]$Condition,

    [Parameter(Mandatory = $true)]
    [string]$OutPath
)

$ErrorActionPreference = "SilentlyContinue"

$os   = Get-CimInstance Win32_OperatingSystem
$cpu  = Get-CimInstance Win32_Processor | Select-Object -First 1
$bios = Get-CimInstance Win32_BIOS | Select-Object -First 1
$cs   = Get-CimInstance Win32_ComputerSystem | Select-Object -First 1
$dg   = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard | Select-Object -First 1

$secureBoot = $null
try {
    $secureBoot = Confirm-SecureBootUEFI
} catch {
    $secureBoot = "Unavailable (Legacy BIOS or non-elevated)"
}

# Capture Kernel DMA Protection and hypervisor fields from an English msinfo32 report
$tmpReport = Join-Path $env:TEMP ("msinfo_posture_" + [guid]::NewGuid().ToString("N") + ".txt")
$kernelDmaProtection = "Not detected"
$hypervisorDetected = $null
try {
    $proc = Start-Process -FilePath "msinfo32.exe" -ArgumentList "/report `"$tmpReport`"" -Wait -PassThru -WindowStyle Hidden
    if (Test-Path $tmpReport) {
        $lines = Get-Content -Path $tmpReport -ErrorAction SilentlyContinue
        foreach ($line in $lines) {
            if ($line -match "Kernel DMA Protection\s+(.+)$") {
                $kernelDmaProtection = $Matches[1].Trim()
            }
            if ($line -match "A hypervisor has been detected") {
                $hypervisorDetected = $line.Trim()
            }
        }
        Remove-Item $tmpReport -Force -ErrorAction SilentlyContinue
    }
} catch {}

# Inspect PCIe devices (read-only) to verify card presence in host device tree
$pciDevices = @()
try {
    $pciDevices = Get-PnpDevice -PresentOnly |
        Where-Object { $_.InstanceId -like "PCI\*" } |
        Select-Object Status, Class, FriendlyName, InstanceId
} catch {}

$posture = [ordered]@{
    schema_version         = 1
    captured_utc           = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    condition_label        = $Condition
    computer_model         = "$($cs.Manufacturer) $($cs.Model)".Trim()
    cpu_name               = $cpu.Name
    bios_version           = "$($bios.Manufacturer) $($bios.SMBIOSBIOSVersion) ($($bios.ReleaseDate))"
    os_caption             = $os.Caption
    os_version             = $os.Version
    os_build               = $os.BuildNumber
    total_physical_ram_gib = [math]::Round(($cs.TotalPhysicalMemory / 1GB), 2)
    secure_boot_enabled    = $secureBoot
    kernel_dma_protection  = $kernelDmaProtection
    hypervisor_note        = $hypervisorDetected
    vbs_status_code        = $dg.VirtualizationBasedSecurityStatus
    security_services_cfg  = @($dg.SecurityServicesConfigured)
    security_services_run  = @($dg.SecurityServicesRunning)
    pci_device_count       = @($pciDevices).Count
    pci_unknown_or_xilinx  = @(
        $pciDevices | Where-Object {
            $_.InstanceId -match "VEN_10EE" -or $_.Status -ne "OK" -or $_.Class -eq "Unknown"
        }
    )
}

$outDir = Split-Path -Parent $OutPath
if ($outDir -and -not (Test-Path $outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}

$posture | ConvertTo-Json -Depth 5 | Out-File -FilePath $OutPath -Encoding utf8
Write-Host "[+] Host posture ($Condition) saved -> $OutPath"
Write-Host "    OS: $($posture.os_caption) ($($posture.os_version))"
Write-Host "    Secure Boot: $($posture.secure_boot_enabled) | Kernel DMA Protection: $($posture.kernel_dma_protection) | VBS: $($posture.vbs_status_code)"
