#Requires -RunAsAdministrator
<#
    Optional step: BitLocker startup PIN (TPM+PIN) for the system drive.
    Intended for laptops; a desktop that never leaves home is usually fine with TPM only.

    Without parameters the script only reports the current state and changes nothing.

    .\BitLocker-PIN.ps1                 report only
    .\BitLocker-PIN.ps1 -Apply          allow and add a startup PIN; lid close = hibernate
    .\BitLocker-PIN.ps1 -Require        after a successful reboot with the PIN: policy "allow" -> "require"
    .\BitLocker-PIN.ps1 -Convert256     re-encrypt the drive with XTS-AES 256 (two runs, see below)

    Modifiers:
    -EnhancedPin      allow letters and symbols in the PIN (see the warning in the script)
    -MinimumPin N     minimum PIN length, 4..20
    -KeepSleepOnLid   do not change the lid close action

    -Convert256 is a two-stage operation, run the same command twice:
      run 1  starts full decryption (the drive is unprotected until stage 2 is finished)
      run 2  when the report shows FullyDecrypted: new recovery password, PIN, encryption with XTS-AES 256
    The recovery password changes: the old one stops working.

    The PIN is typed interactively. It is never written to disk, to the console or to a log.
    The recovery password IS printed during -Convert256. Do not run this script under Start-Transcript.
#>
param(
    [switch]$Apply,
    [switch]$Require,
    [switch]$Convert256,
    [switch]$EnhancedPin,
    [ValidateRange(0, 20)][int]$MinimumPin = 0,   # 0 = leave the Windows default
    [switch]$KeepSleepOnLid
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
        Status      = "$($v.VolumeStatus)"
        Method      = "$($v.EncryptionMethod)"
        Types       = @($v.KeyProtector | ForEach-Object { "$($_.KeyProtectorType)" })
        HasPin      = [bool]($v.KeyProtector | Where-Object KeyProtectorType -eq 'TpmPin')
        HasTpmOnly  = [bool]($v.KeyProtector | Where-Object KeyProtectorType -eq 'Tpm')
        HasRecovery = [bool]($v.KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword')
    }
}
function Show-State ($s) {
    "drive             : $drive"
    "volume status     : $($s.Status) ($($s.Volume.EncryptionPercentage)% encrypted)"
    "protection        : $($s.Volume.ProtectionStatus)"
    "encryption method : $($s.Method)"
    "key protectors    : $($s.Types -join ', ')"
    "startup PIN       : $(if ($s.HasPin) { 'yes' } else { 'no' })"
    "recovery password : $(if ($s.HasRecovery) { 'yes' } else { 'NO' })"
}
function Get-KernelDmaProtection {
    # The value msinfo32 shows as "Kernel DMA Protection":
    # NtQuerySystemInformation, class 202 (SystemDmaGuardPolicyInformation), one byte
    $sig = '[DllImport("ntdll.dll")] public static extern int NtQuerySystemInformation(int c, out byte v, int len, out int ret);'
    try {
        $t = Add-Type -MemberDefinition $sig -Name DmaGuard -Namespace Win32 -PassThru -ErrorAction Stop
        [byte]$v = 0; $ret = 0
        $status = $t::NtQuerySystemInformation(202, [ref]$v, 1, [ref]$ret)
        if ($status -ne 0) { return "unknown (status 0x$('{0:X8}' -f $status))" }
        if ($v -ne 0) { 'On' } else { 'Off' }
    } catch { "unknown ($($_.Exception.Message))" }
}
function Set-StartupPolicy ($Mode) {
    # Names and values verified against C:\Windows\PolicyDefinitions\VolumeEncryption.admx
    # 0 = do not allow, 1 = require, 2 = allow
    Set-Reg $fve UseAdvancedStartup 1
    Set-Reg $fve EnableBDEWithNoTPM 0
    if ($Mode -eq 'Require') {
        Set-Reg $fve UseTPM 0
        Set-Reg $fve UseTPMPIN 1
        Set-Reg $fve UseTPMKey 0
        Set-Reg $fve UseTPMKeyPIN 0
        return
    }
    # "Allow" keeps the existing TPM-only protector valid until the PIN is added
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
}
function Read-Pin {
    # Interactive, never stored. Returns a SecureString, or nothing when the two entries differ.
    $p1 = Read-Host 'Enter startup PIN' -AsSecureString
    $p2 = Read-Host 'Repeat startup PIN' -AsSecureString
    $b1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($p1)
    $b2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($p2)
    try     { $same = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b1) -ceq [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b2) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b1); [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b2) }
    $p2.Dispose()
    if (-not $same) { $p1.Dispose(); return }
    $p1
}
function Set-LidHibernate {
    if ($KeepSleepOnLid) { return }
    if (-not (Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue)) { Write-Host 'skip lid close action: no battery, not a laptop'; return }
    powercfg /hibernate on
    # "Lid close action" (the GUID is used: the LIDACTION alias is missing on some systems). 2 = hibernate
    $lid = '5ca83367-6e45-459f-a27b-476b1d01c936'
    powercfg /setacvalueindex SCHEME_CURRENT SUB_BUTTONS $lid 2
    powercfg /setdcvalueindex SCHEME_CURRENT SUB_BUTTONS $lid 2
    powercfg /setactive SCHEME_CURRENT
    Write-Host 'set  lid close action = hibernate (AC and battery)'
}

# ---------- report ----------
$tpm = Get-Tpm -ErrorAction SilentlyContinue
"TPM present/ready : $($tpm.TpmPresent) / $($tpm.TpmReady)"
$state = Get-State
Show-State $state
"kernel DMA protect: $(Get-KernelDmaProtection)"
if ($state.Method -notin 'XtsAes256', 'None', '') {
    "note: encryption method is $($state.Method). It cannot be changed in place; -Convert256 decrypts and re-encrypts the drive."
}
""
"Sleep keeps the key in memory; hibernation does not. Hibernate (or shut down) before the laptop leaves your hands."

if (-not ($Apply -or $Require -or $Convert256)) { "`nReport only. Re-run with -Apply, -Require or -Convert256."; return }
if (-not ($tpm.TpmPresent -and $tpm.TpmReady)) { Write-Warning 'TPM is not present or not ready. Nothing changed.'; return }

# ---------- -Convert256: decrypt, then encrypt again with XTS-AES 256 and TPM+PIN ----------
if ($Convert256) {
    if ($Apply -or $Require) { Write-Warning '-Convert256 runs alone: it sets the PIN itself. Nothing changed.'; return }
    switch ($state.Status) {
        'FullyEncrypted' {
            if ($state.Method -eq 'XtsAes256') { 'Already XTS-AES 256. Nothing to do.'; return }
            ""
            "Stage 1 of 2: full decryption of $drive. Until stage 2 is finished the drive is NOT protected:"
            "keep the laptop at home, on AC power. All key protectors are removed, the current recovery password stops working."
            if ((Read-Host 'Type YES to start decryption') -cne 'YES') { 'Cancelled. Nothing changed.'; return }
            Disable-BitLocker -MountPoint $drive -ErrorAction Stop | Out-Null
            "Decryption started. Re-run this script without parameters to watch progress,"
            "then run it with -Convert256 again when volume status is FullyDecrypted."
            return
        }
        'FullyDecrypted' { }   # stage 2 below
        default {
            "Volume status is $($state.Status), $($state.Volume.EncryptionPercentage)% encrypted. Wait until it settles and re-run."
            return
        }
    }

    ""
    "Stage 2 of 2: encrypt $drive with XTS-AES 256, protected by TPM + startup PIN."
    "Consequences: the PIN is asked at every power-on and every resume from hibernation;"
    "an unattended reboot (remote, after updates) will stop at the PIN prompt."
    if ((Read-Host 'Type YES to continue') -cne 'YES') { 'Cancelled. Nothing changed.'; return }

    Set-Reg $fve EncryptionMethodWithXtsOs 7   # 7 = XTS-AES 256
    Set-StartupPolicy 'Allow'

    if (-not $state.HasRecovery) {
        try   { Add-BitLockerKeyProtector -MountPoint $drive -RecoveryPasswordProtector -ErrorAction Stop -WarningAction SilentlyContinue | Out-Null }
        catch { Write-Warning "Recovery password was NOT added: $($_.Exception.Message)"; return }
    }
    ""
    "NEW recovery password (the old one is no longer valid). Save it OUTSIDE this laptop (KeePass) now:"
    (Get-BitLockerVolume -MountPoint $drive).KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword' | ForEach-Object { "  $($_.RecoveryPassword)" }
    if ((Read-Host 'Type SAVED when it is stored outside this laptop') -cne 'SAVED') {
        'Stopped before encryption. The recovery password stays valid; re-run with -Convert256 to continue.'; return
    }

    $pin = Read-Pin
    if (-not $pin) { Write-Warning 'PINs do not match. Encryption was not started. Re-run with -Convert256.'; return }
    try {
        # Full (not used-space-only) encryption: the drive was in plain text for a while.
        # The default hardware test is kept: encryption starts only after a restart where the PIN worked.
        Enable-BitLocker -MountPoint $drive -EncryptionMethod XtsAes256 -TpmAndPinProtector -Pin $pin -ErrorAction Stop | Out-Null
    } catch {
        Write-Warning "Encryption was NOT started: $($_.Exception.Message)"; return
    } finally {
        $pin.Dispose()
    }
    Set-LidHibernate
    ""; Show-State (Get-State)
    "`nRestart now with the recovery password at hand. The PIN prompt must appear BEFORE Windows starts;"
    "encryption begins after that restart. Run the script without parameters to watch progress."
    return
}

# ---------- -Apply: add the startup PIN ----------
if ($Apply) {
    if ($state.Status -ne 'FullyEncrypted' -or "$($state.Volume.ProtectionStatus)" -ne 'On') {
        Write-Warning 'The system drive must be fully encrypted with protection On first. Nothing changed.'; return
    }
    if (-not $state.HasRecovery) {
        Write-Warning 'There is no recovery password protector. Add one and save it OUTSIDE this laptop first:'
        "  Add-BitLockerKeyProtector -MountPoint $drive -RecoveryPasswordProtector"
        'Nothing changed.'; return
    }
    if ($state.HasPin) {
        'Startup PIN protector already exists.'
    } else {
        ""
        "Before continuing make sure the recovery password is saved outside this laptop (e.g. in KeePass)."
        "To see it:  manage-bde -protectors -get $drive"
        "Consequences: the PIN is asked at every power-on and every resume from hibernation;"
        "an unattended reboot (remote, after updates) will stop at the PIN prompt."
        if ((Read-Host 'Type YES to continue') -cne 'YES') { 'Cancelled. Nothing changed.'; return }

        Set-StartupPolicy 'Allow'
        $pin = Read-Pin
        if (-not $pin) { Write-Warning 'PINs do not match. Policies were set, no protector was added. Re-run the script.'; return }
        try {
            Add-BitLockerKeyProtector -MountPoint $drive -TpmAndPinProtector -Pin $pin -ErrorAction Stop | Out-Null
        } catch {
            Write-Warning "PIN protector was NOT added: $($_.Exception.Message)"; return
        } finally {
            $pin.Dispose()
        }
        $state = Get-State
        ""; Show-State $state
        if (-not $state.HasPin) { Write-Warning "TpmPin protector not found after adding. Check manually: manage-bde -protectors -get $drive" }
        if ($state.HasTpmOnly)  { Write-Warning 'A TPM-only protector is still present: the drive can still unlock without the PIN. Review with manage-bde -protectors -get.' }
        "`nRestart now and confirm the PIN prompt appears BEFORE Windows starts, while the recovery password is at hand."
        "After that restart you may run:  .\BitLocker-PIN.ps1 -Require"
    }
    Set-LidHibernate
}

# ---------- -Require: policy "allow" -> "require" (only once the PIN is proven to work) ----------
if ($Require) {
    $state = Get-State
    if (-not $state.HasPin)  { Write-Warning 'There is no startup PIN protector yet. Run with -Apply first. Policy not changed.'; return }
    if ($state.HasTpmOnly)   { Write-Warning 'A TPM-only protector is still present; "require PIN" would contradict it. Policy not changed.'; return }
    if ($Apply)              { Write-Warning 'Restart and enter the PIN once before -Require. Policy not changed.'; return }
    Set-StartupPolicy 'Require'
    'Policy now requires TPM + PIN; TPM-only, startup key and key + PIN are not allowed.'
}

"`nDone."
