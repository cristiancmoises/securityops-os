# CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=4b0aff0daacc545bb4403c87e3878daf owner="Cristian Cezar Mois\u00e9s"
<#
.SYNOPSIS
  Read-only readiness check before installing Security Ops OS from a Windows PC.

.DESCRIPTION
  Checks, without changing anything:
    - the downloaded ISO against its .sha256 file (optional)
    - UEFI boot mode, Secure Boot, BitLocker, Fast Startup
    - partition style and unallocated space on the Windows disk
  Prints plain-language next steps. Run it in PowerShell; "Run as
  administrator" lets it read Secure Boot and BitLocker status too.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\SecurityOps-Check.ps1 -Iso .\securityops-live.iso -Sha256 8f3b...d99

  -Sha256 takes the "Full ISO SHA-256" from the download page; -Checksum takes a
  file whose first word is the hash (defaults to <Iso>.sha256).

.NOTES
  Security Ops OS - (c) Cristian Cezar Moises - AGPL-3.0-or-later
  This script never writes to disks, firmware, the registry or boot settings.
#>
[CmdletBinding()]
param(
  [string]$Iso,
  [string]$Sha256,
  [string]$Checksum
)

$ErrorActionPreference = 'Stop'
$MinFreeGiB = 64
$script:Failures = 0
$script:Warnings = 0

function Say([string]$Level, [string]$Text, [string]$Hint = '') {
  $color = @{ OK = 'Green'; WARN = 'Yellow'; FAIL = 'Red'; INFO = 'Cyan' }[$Level]
  Write-Host ('[{0,-4}] {1}' -f $Level, $Text) -ForegroundColor $color
  if ($Hint) { Write-Host ('       -> ' + $Hint) }
  if ($Level -eq 'FAIL') { $script:Failures++ }
  if ($Level -eq 'WARN') { $script:Warnings++ }
}

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
  ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Host ''
Write-Host 'Security Ops OS - Windows readiness check (read-only)' -ForegroundColor Cyan
Write-Host ''

# --- 1. ISO integrity ------------------------------------------------------
if ($Iso) {
  if (-not (Test-Path -LiteralPath $Iso -PathType Leaf)) {
    Say FAIL "ISO not found: $Iso"
  } else {
    $expected = $null
    if ($Sha256) {
      $expected = $Sha256.Trim().ToLowerInvariant()
    } else {
      if (-not $Checksum) { $Checksum = "$Iso.sha256" }
      if (Test-Path -LiteralPath $Checksum -PathType Leaf) {
        $expected = ((Get-Content -LiteralPath $Checksum -TotalCount 1) -split '\s+')[0].Trim().ToLowerInvariant()
      }
    }
    if (-not $expected) {
      Say WARN 'No expected hash given.' 'Re-run with -Sha256 and the "Full ISO SHA-256" value from the download page.'
    } else {
      Write-Host '       Computing SHA-256 (this can take a minute)...'
      $actual = (Get-FileHash -LiteralPath $Iso -Algorithm SHA256).Hash.ToLowerInvariant()
      if ($expected -match '^[0-9a-f]{64}$' -and $actual -eq $expected) {
        Say OK 'ISO checksum matches.'
      } else {
        Say FAIL 'ISO checksum does NOT match.' 'Delete the file and download it again; do not write a corrupted ISO to USB.'
      }
    }
  }
} else {
  Say INFO 'No -Iso given: skipping the download check.'
}

# --- 2. Firmware mode and Secure Boot -------------------------------------
$fw = $env:firmware_type
if ($fw -eq 'UEFI') {
  Say OK 'This PC boots in UEFI mode.'
} elseif ($fw -eq 'Legacy') {
  Say FAIL 'This PC boots Windows in legacy BIOS mode.' 'Security Ops installs in UEFI mode only; a dual boot with this Windows install is not supported.'
} else {
  Say WARN 'Could not determine the firmware mode.'
}

try {
  if (Confirm-SecureBootUEFI) {
    Say FAIL 'Secure Boot is ON; the installer refuses to run while it is enabled.' 'Turn it OFF in the firmware setup (often F2/Del/F10 at power-on, "Security" or "Boot" tab) before booting the USB stick.'
  } else {
    Say OK 'Secure Boot is off.'
  }
} catch [System.UnauthorizedAccessException] {
  Say INFO 'Secure Boot status needs "Run as administrator".'
} catch {
  Say INFO 'Secure Boot status unavailable on this PC.'
}

# --- 3. BitLocker ---------------------------------------------------------
$sysDrive = $env:SystemDrive
if ($isAdmin -and (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) {
  try {
    $bl = Get-BitLockerVolume -MountPoint $sysDrive
    if ($bl.ProtectionStatus -eq 'On') {
      Say WARN "BitLocker protects $sysDrive." 'Save your recovery key first (https://aka.ms/myrecoverykey). Windows may ask for it once after the boot menu changes. Suspending protection before installing avoids that prompt.'
    } else {
      Say OK "BitLocker is not protecting $sysDrive."
    }
  } catch { Say INFO 'Could not read BitLocker status.' }
} else {
  Say INFO 'BitLocker status needs "Run as administrator".'
}

# --- 4. Fast Startup ------------------------------------------------------
try {
  $hb = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name HiberbootEnabled -ErrorAction Stop).HiberbootEnabled
  if ($hb -eq 1) {
    Say WARN 'Fast Startup is ON.' 'Recommended for dual boot: Control Panel > Power Options > "Choose what the power buttons do" > untick "Turn on fast startup".'
  } else {
    Say OK 'Fast Startup is off.'
  }
} catch { Say INFO 'Fast Startup setting not found.' }

# --- 5. Disk layout and free space ----------------------------------------
try {
  $part = Get-Partition -DriveLetter $sysDrive.TrimEnd(':')
  $disk = Get-Disk -Number $part.DiskNumber
  $sizeGiB = [math]::Round($disk.Size / 1GB, 1)
  Say INFO ("Windows disk: #{0} {1} ({2} GiB, {3})" -f $disk.Number, $disk.FriendlyName, $sizeGiB, $disk.PartitionStyle)
  $freeGiB = [math]::Round($disk.LargestFreeExtent / 1GB, 3)
  # LargestFreeExtent omits the start offset. Allow for rounding and a 1 MiB guard at each end.
  $requiredBytes = $MinFreeGiB * 1GB + 4MB
  if ($disk.PartitionStyle -ne 'GPT') {
    Say FAIL 'The Windows disk is not GPT.' 'Installing alongside Windows needs a GPT disk (standard on Windows 10/11 UEFI PCs).'
  } elseif ($disk.LargestFreeExtent -ge $requiredBytes) {
    Say OK "$freeGiB GiB of unallocated space is ready for Security Ops."
  } else {
    $canShrink = $null
    try {
      $sup = Get-PartitionSupportedSize -DriveLetter $sysDrive.TrimEnd(':')
      $canShrink = [math]::Round(($part.Size - $sup.SizeMin) / 1GB, 1)
    } catch { }
    $hint = 'Win+X > Disk Management > right-click ' + $sysDrive + ' > Shrink Volume > enter 71680 MB (70 GiB). Leave the new space Unallocated.'
    if ($null -ne $canShrink) { $hint += " Windows reports up to $canShrink GiB can be shrunk." }
    Say WARN "Largest unallocated region is about $freeGiB GiB. Prepare 70 GiB so at least $MinFreeGiB GiB remains after partition alignment." $hint
  }
} catch {
  Say INFO 'Could not read the disk layout (try "Run as administrator").'
}

# --- 6. Clock hint for dual boot ------------------------------------------
try {
  $utc = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation' -Name RealTimeIsUniversal -ErrorAction Stop).RealTimeIsUniversal
  if ($utc -eq 1) { Say OK 'Windows keeps the hardware clock in UTC (no clock drift between systems).' }
} catch {
  Say INFO 'Optional: Windows keeps the hardware clock in local time, so the clock may look shifted after switching systems. See the install guide, section "Clock".'
}

Write-Host ''
if ($script:Failures -gt 0) {
  Write-Host "Result: $($script:Failures) problem(s) must be fixed first." -ForegroundColor Red
  exit 1
} elseif ($script:Warnings -gt 0) {
  Write-Host "Result: ready after $($script:Warnings) recommended step(s) above." -ForegroundColor Yellow
} else {
  Write-Host 'Result: ready. Write the ISO to a USB stick and boot from it.' -ForegroundColor Green
}
exit 0
