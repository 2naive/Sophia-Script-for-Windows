#Requires -RunAsAdministrator
# Additions to Sophia Script. Run AFTER Sophia.ps1, under the same user account.
# Re-run after every Sophia run and after Windows feature updates.

function Set-Reg ($Path, $Name, $Value, $Type = 'DWord') {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
    Write-Host "set  $Path : $Name = $Value"
}

# --- 1. Activity history: do not collect, do not upload
$p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
Set-Reg $p PublishUserActivities 0
Set-Reg $p UploadUserActivities 0

# --- 2. Location: deny access (the lfsvc service is left alone - soft variant)
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location' Value Deny String

# --- 3. Online speech recognition
Set-Reg 'HKCU:\Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy' HasAccepted 0

# --- 4. Inking, typing and contacts harvesting
$p = 'HKCU:\Software\Microsoft\InputPersonalization'
Set-Reg $p RestrictImplicitInkCollection 1
Set-Reg $p RestrictImplicitTextCollection 1
Set-Reg "$p\TrainedDataStore" HarvestContacts 0
Set-Reg 'HKCU:\Software\Microsoft\Input\TIPC' Enabled 0
Set-Reg 'HKCU:\Software\Microsoft\Personalization\Settings' AcceptedPrivacyPolicy 0

# --- 5. App launch tracking
Set-Reg 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' Start_TrackProgs 0

# --- 6. Developer tools: telemetry opt-out (machine-wide environment variables)
$optOut = @{
    POWERSHELL_TELEMETRY_OPTOUT = '1'   # PowerShell 7
    DOTNET_CLI_TELEMETRY_OPTOUT = '1'   # .NET SDK / CLI
    DO_NOT_TRACK                = '1'   # convention honoured by a number of CLI tools
}
foreach ($k in $optOut.Keys) {
    [Environment]::SetEnvironmentVariable($k, $optOut[$k], 'Machine')
    Write-Host "env  $k = $($optOut[$k])"
}

# --- 7. Chrome policies (Chrome will show "Managed by your organization")
$p = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
Set-Reg $p MetricsReportingEnabled 0
Set-Reg $p UrlKeyedAnonymizedDataCollectionEnabled 0
Set-Reg $p DnsOverHttpsMode 'off' String   # use system DNS, so the DNS filter applies

# --- 8. Edge policies (only matter while Edge is installed)
$p = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
Set-Reg $p DiagnosticData 0
Set-Reg $p PersonalizationReportingEnabled 0
Set-Reg $p UserFeedbackAllowed 0

# --- 9. Do not auto-install vendor companion apps when a device is plugged in
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Device Metadata' PreventDeviceMetadataFromNetwork 1

# --- 10. No restart without consent
# Updates are downloaded automatically, but installed only after the user confirms
$au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
Set-Reg $au NoAutoUpdate 0
Set-Reg $au AUOptions 3
Set-Reg $au NoAutoRebootWithLoggedOnUsers 1
# Active hours 08:00-02:00 (18 hours is the maximum)
$wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
Set-Reg $wu SetActiveHours 1
Set-Reg $wu ActiveHoursStart 8
Set-Reg $wu ActiveHoursEnd 2

# --- 11. Driver vendors' "improvement programs": disable only what is actually present
$tasks    = 'StartAUEP', 'NvTmRep*', 'NvTmMon*', 'IntelSURQC*'
$services = 'NvTelemetryContainer', 'SystemUsageReportSvc_QUEENCREEK'
Get-ScheduledTask -TaskName $tasks -ErrorAction Ignore | ForEach-Object {
    Write-Host "task $($_.TaskPath)$($_.TaskName) -> disabled"
    $_ | Disable-ScheduledTask | Out-Null
}
Get-Service -Name $services -ErrorAction Ignore | ForEach-Object {
    Write-Host "svc  $($_.Name) -> disabled"
    $_ | Stop-Service -Force -ErrorAction Ignore
    $_ | Set-Service -StartupType Disabled
}

# --- 12. Defender: cloud protection on, never send file samples
# Written as policy: O&O ShutUp10++ (S012) sets SpyNetReporting = 0 as policy, and a policy overrides Set-MpPreference
$p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet'
Set-Reg $p SpyNetReporting 2
Set-Reg $p SubmitSamplesConsent 2

# --- 13. Visual Studio / Build Tools: opt out of the Customer Experience Improvement Program
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\VisualStudio\SQM' OptIn 0

# --- 14. Hyper-V (restart required; Pro and higher only)
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart | Out-Null
Write-Host 'set  Hyper-V enabled (restart required)'

Write-Host "`nDone. Sign out and back in for environment variables to take effect."
