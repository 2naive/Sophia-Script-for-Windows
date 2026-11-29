# Read-only check of the privacy setup (Sophia Script + Extras.ps1). Changes nothing.
# Run in PowerShell as administrator (BitLocker status needs it). Prints OK / DIFF per line.

function Reg ($Path, $Name) {
    $v = (Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue).$Name
    if ($null -eq $v) { '<not set>' } else { "$v" }
}
function Check ($Title, $Actual, $Expected) {
    $ok = @($Expected) -contains "$Actual"
    '{0,-5} {1,-46} {2}  (expected: {3})' -f $(if ($ok) { 'OK' } else { 'DIFF' }), $Title, $Actual, (@($Expected) -join ' or ')
}

$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
"Windows $($cv.DisplayVersion) build $($cv.CurrentBuild).$($cv.UBR) $($cv.EditionID)"

"`n== Telemetry"
foreach ($s in 'DiagTrack', 'WerSvc') {
    $svc = Get-Service $s -ErrorAction SilentlyContinue
    Check "service $s" "$($svc.Status)/$($svc.StartType)" 'Stopped/Disabled'
}
Check 'AllowTelemetry' (Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection' AllowTelemetry) '1', '0'
$tasks = 'Microsoft Compatibility Appraiser', 'Microsoft Compatibility Appraiser Exp', 'MareBackup', 'Proxy',
         'Consolidator', 'UsbCeip', 'Microsoft-Windows-DiskDiagnosticDataCollector', 'QueueReporting'
Get-ScheduledTask -TaskName $tasks -ErrorAction SilentlyContinue | ForEach-Object { Check "task $($_.TaskName)" "$($_.State)" 'Disabled' }
Check 'AdvertisingID' (Reg 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' Enabled) '0'
Check 'TailoredExperiences' (Reg 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy' TailoredExperiencesWithDiagnosticDataEnabled) '0'
Check 'Windows tips' (Reg 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' 'SubscribedContent-338389Enabled') '0'
Check 'Bing in Start search (1 = off)' (Reg 'HKCU:\Software\Policies\Microsoft\Windows\Explorer' DisableSearchBoxSuggestions) '1'
Check 'Delivery Optimization mode' (Reg 'Registry::HKEY_USERS\S-1-5-20\SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Settings' DownloadMode) '0'

"`n== Security (must NOT be weakened)"
Check 'UAC prompt level' (Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' ConsentPromptBehaviorAdmin) '5'
# Deliberate choice: downloaded files are not marked as coming from the internet
Check 'Mark of the Web removed (by design)' (Reg 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments' SaveZoneInformation) '1'
$av = (Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue).displayName -join ', '
"      antivirus products registered: $av"
$mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
Check 'Defender real-time protection' "$($mp.RealTimeProtectionEnabled)" 'True'
$pref = Get-MpPreference -ErrorAction SilentlyContinue
Check 'Defender network protection' "$($pref.EnableNetworkProtection)" '1'
Check 'Defender PUA protection' "$($pref.PUAProtection)" '1'
Check 'Defender cloud protection (2 = on)' "$($pref.MAPSReporting)" '2'
Check 'Defender sample submission (2 = never)' "$($pref.SubmitSamplesConsent)" '2'
$bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue
Check 'BitLocker protection' "$($bl.ProtectionStatus)" 'On'
"      BitLocker volume status: $($bl.VolumeStatus), method: $($bl.EncryptionMethod)"
# Startup PIN is expected on laptops only (see BitLocker-PIN.ps1)
if (Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue) {
    Check 'BitLocker startup PIN' "$([bool]($bl.KeyProtector | Where-Object KeyProtectorType -eq 'TpmPin'))" 'True'
}
# Same value msinfo32 shows: NtQuerySystemInformation, class 202 (SystemDmaGuardPolicyInformation)
$dma = try {
    $t = Add-Type -Name DmaGuard -Namespace Win32 -PassThru -ErrorAction Stop -MemberDefinition '[DllImport("ntdll.dll")] public static extern int NtQuerySystemInformation(int c, out byte v, int len, out int ret);'
    [byte]$v = 0; $ret = 0
    if ($t::NtQuerySystemInformation(202, [ref]$v, 1, [ref]$ret) -ne 0) { 'unknown' } elseif ($v -ne 0) { 'On' } else { 'Off' }
} catch { 'unknown' }
Check 'Kernel DMA Protection' $dma 'On'

"`n== Extras.ps1"
Check 'activity: publish' (Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' PublishUserActivities) '0'
Check 'activity: upload' (Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' UploadUserActivities) '0'
Check 'location access' (Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location' Value) 'Deny'
Check 'online speech' (Reg 'HKCU:\Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy' HasAccepted) '0'
Check 'inking collection (1 = restricted)' (Reg 'HKCU:\Software\Microsoft\InputPersonalization' RestrictImplicitInkCollection) '1'
Check 'typing collection (1 = restricted)' (Reg 'HKCU:\Software\Microsoft\InputPersonalization' RestrictImplicitTextCollection) '1'
Check 'app launch tracking' (Reg 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' Start_TrackProgs) '0'
Check 'Chrome metrics' (Reg 'HKLM:\SOFTWARE\Policies\Google\Chrome' MetricsReportingEnabled) '0'
Check 'Chrome DoH mode' (Reg 'HKLM:\SOFTWARE\Policies\Google\Chrome' DnsOverHttpsMode) 'off'
Check 'device companion apps blocked' (Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Device Metadata' PreventDeviceMetadataFromNetwork) '1'
Check 'env POWERSHELL_TELEMETRY_OPTOUT' "$([Environment]::GetEnvironmentVariable('POWERSHELL_TELEMETRY_OPTOUT', 'Machine'))" '1'
Check 'env DOTNET_CLI_TELEMETRY_OPTOUT' "$([Environment]::GetEnvironmentVariable('DOTNET_CLI_TELEMETRY_OPTOUT', 'Machine'))" '1'
Check 'env DO_NOT_TRACK' "$([Environment]::GetEnvironmentVariable('DO_NOT_TRACK', 'Machine'))" '1'
Check 'Visual Studio telemetry opt-in' (Reg 'HKLM:\SOFTWARE\Policies\Microsoft\VisualStudio\SQM' OptIn) '0'
Check 'Hyper-V' "$((Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -ErrorAction SilentlyContinue).State)" 'Enabled'

"`n== Updates and restarts"
$au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
Check 'AUOptions' (Reg $au AUOptions) '3', '2'
Check 'NoAutoRebootWithLoggedOnUsers' (Reg $au NoAutoRebootWithLoggedOnUsers) '1'
$wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
"      active hours policy: set=$(Reg $wu SetActiveHours) start=$(Reg $wu ActiveHoursStart) end=$(Reg $wu ActiveHoursEnd)"

"`n== DNS (per active adapter)"
Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up' | ForEach-Object {
    $dns = (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).ServerAddresses -join ', '
    "      $($_.Name): $dns"
}

"`n== Apps"
Check 'Microsoft Store present' "$([bool](Get-AppxPackage -Name Microsoft.WindowsStore))" 'True'
Check 'Copilot removed' "$([bool](Get-AppxPackage -Name Microsoft.Copilot))" 'False'
"`nDone. Lines marked DIFF need a look."
