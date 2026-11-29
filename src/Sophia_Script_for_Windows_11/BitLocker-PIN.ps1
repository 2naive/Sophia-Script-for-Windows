#Requires -RunAsAdministrator
<#
    Optional step: BitLocker startup PIN (TPM+PIN) for the system drive.
    Intended for laptops; a desktop that never leaves home is usually fine with TPM only.

    Without -Apply the script only reports the current state and changes nothing.

    .\BitLocker-PIN.ps1                      report only
    .\BitLocker-PIN.ps1 -Apply               allow and add a numeric startup PIN
    .\BitLocker-PIN.ps1 -Apply -EnhancedPin  allow letters and symbols in the PIN (see the warning below)
    .\BitLocker-PIN.ps1 -Apply -HibernateOnLid   also hibernate instead of sleep when the lid is closed

    The PIN is typed interactively. It is never written to disk, to the console or to a log.
    Do not run this script under Start-Transcript.
#>
param(
    [switch]$Apply,
    [switch]$EnhancedPin,
    [ValidateRange(0, 20)][int]$MinimumPin = 0,   # 0 = leave the Windows default
    [switch]$HibernateOnLid
)

$drive = $env:SystemDrive
$fve   = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'

function Set-Reg ($Path, $Name, $Value) {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
    Write-Host "set  $Path : $Name = $Value"
}
function Get-State {
    $v = Get-BitLockerVolume -MountPoint $drive -ErrorAction Stop
    [pscustomobject]@{
        Volume      = $v
        Types       = @($v.KeyProtector | ForEach-Object { "$($_.KeyProtectorType)" })
        HasPin      = [bool]($v.KeyProtector | Where-Object KeyProtectorType -eq 'TpmPin')
        HasTpmOnly  = [bool]($v.KeyProtector | Where-Object KeyProtectorType -eq 'Tpm')
        HasRecovery = [bool]($v.KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword')
    }
}
function Show-State ($s) {
    "drive             : $drive"
    "volume status     : $($s.Volume.VolumeStatus)"
    "protection        : $($s.Volume.ProtectionStatus)"
    "encryption method : $($s.Volume.EncryptionMethod)"
    "key protectors    : $($s.Types -join ', ')"
    "startup PIN       : $(if ($s.HasPin) { 'yes' } else { 'no' })"
    "recovery password : $(if ($s.HasRecovery) { 'yes' } else { 'NO' })"
}

# ---------- report ----------
$tpm = Get-Tpm -ErrorAction SilentlyContinue
"TPM present/ready : $($tpm.TpmPresent) / $($tpm.TpmReady)"
$state = Get-State
Show-State $state
if ("$($state.Volume.EncryptionMethod)" -ne 'XtsAes256') {
    "note: encryption method is $($state.Volume.EncryptionMethod). It cannot be changed on an encrypted drive;"
    "      XTS-AES 256 would require full decryption and re-encryption. This script does not do that."
}
""
"Check manually: run msinfo32 and look for 'Kernel DMA Protection: On'."
"Sleep keeps the key in memory; hibernation does not. Hibernate (or shut down) before the laptop leaves your hands."

if (-not $Apply) { "`nReport only. Re-run with -Apply to add a startup PIN."; return }

# ---------- preconditions ----------
if (-not ($tpm.TpmPresent -and $tpm.TpmReady)) { Write-Warning 'TPM is not present or not ready. Nothing changed.'; return }
if ("$($state.Volume.VolumeStatus)" -ne 'FullyEncrypted' -or "$($state.Volume.ProtectionStatus)" -ne 'On') {
    Write-Warning 'The system drive must be fully encrypted with protection On first. Nothing changed.'; return
}
if (-not $state.HasRecovery) {
    Write-Warning 'There is no recovery password protector. Add one and save it OUTSIDE this laptop first:'
    "  Add-BitLockerKeyProtector -MountPoint $drive -RecoveryPasswordProtector"
    'Nothing changed.'; return
}
if ($state.HasPin) { "Startup PIN protector already exists. Nothing to do."; return }

""
"Before continuing make sure the recovery password is saved outside this laptop (e.g. in KeePass)."
"To see it:  manage-bde -protectors -get $drive"
"Consequences: the PIN is asked at every power-on and every resume from hibernation;"
"an unattended reboot (remote, after updates) will stop at the PIN prompt."
if ((Read-Host 'Type YES to continue') -cne 'YES') { 'Cancelled. Nothing changed.'; return }

# ---------- policy: allow additional authentication at startup ----------
# Names and values verified against C:\Windows\PolicyDefinitions\VolumeEncryption.admx
# 0 = do not allow, 1 = require, 2 = allow. "Allow" is used so the existing TPM protector stays valid until the PIN is added.
Set-Reg $fve UseAdvancedStartup 1
Set-Reg $fve EnableBDEWithNoTPM 0
Set-Reg $fve UseTPM 2
Set-Reg $fve UseTPMPIN 2
Set-Reg $fve UseTPMKey 2
Set-Reg $fve UseTPMKeyPIN 2
if ($EnhancedPin) {
    Write-Warning 'Enhanced PIN: the pre-boot keyboard uses the US layout and not every firmware supports all characters.'
    Write-Warning 'Use only Latin letters and digits, and test a reboot while you still have the recovery password at hand.'
    Set-Reg $fve UseEnhancedPin 1
}
if ($MinimumPin -ge 4) { Set-Reg $fve MinimumPIN $MinimumPin }

# ---------- PIN (interactive, never stored) ----------
$pin1 = Read-Host 'Enter startup PIN' -AsSecureString
$pin2 = Read-Host 'Repeat startup PIN' -AsSecureString
$b1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($pin1)
$b2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($pin2)
try     { $same = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b1) -ceq [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b2) }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b1); [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b2) }
if (-not $same) { Write-Warning 'PINs do not match. Policies were set, no protector was added. Re-run the script.'; return }

try {
    Add-BitLockerKeyProtector -MountPoint $drive -TpmAndPinProtector -Pin $pin1 -ErrorAction Stop | Out-Null
} catch {
    Write-Warning "PIN protector was NOT added: $($_.Exception.Message)"; return
} finally {
    $pin1.Dispose(); $pin2.Dispose()
}

# ---------- verify ----------
$state = Get-State
""; Show-State $state
if (-not $state.HasPin) { Write-Warning "TpmPin protector not found after adding. Check manually: manage-bde -protectors -get $drive" }
if ($state.HasTpmOnly)  { Write-Warning 'A TPM-only protector is still present: the drive can still unlock without the PIN. Review with manage-bde -protectors -get.' }

# ---------- optional: hibernate instead of sleep on lid close ----------
if ($HibernateOnLid) {
    powercfg /hibernate on
    # Lid close action setting (GUID is used: the LIDACTION alias is missing on desktops). 2 = hibernate
    $lid = '5ca83367-6e45-459f-a27b-476b1d01c936'
    powercfg /setacvalueindex SCHEME_CURRENT SUB_BUTTONS $lid 2
    powercfg /setdcvalueindex SCHEME_CURRENT SUB_BUTTONS $lid 2
    powercfg /setactive SCHEME_CURRENT
    'set  lid close action = hibernate (AC and battery)'
}

"`nDone. Restart now and confirm the PIN prompt appears BEFORE Windows starts, while the recovery password is at hand."
