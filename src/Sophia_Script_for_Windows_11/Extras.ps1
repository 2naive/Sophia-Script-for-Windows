#Requires -RunAsAdministrator
# Дополнения к Sophia Script. Запускать ПОСЛЕ Sophia.ps1, под той же учётной записью.

function Set-Reg ($Path, $Name, $Value, $Type = 'DWord') {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}

# 1. Журнал действий: не вести и не отправлять
$p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
Set-Reg $p PublishUserActivities 0
Set-Reg $p UploadUserActivities 0

# 2. Местоположение: запретить доступ (служба остаётся — мягкий вариант)
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location' Value Deny String

# 3. Распознавание речи в облаке
Set-Reg 'HKCU:\Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy' HasAccepted 0

# 4. Сбор рукописного ввода, набора текста и контактов
$p = 'HKCU:\Software\Microsoft\InputPersonalization'
Set-Reg $p RestrictImplicitInkCollection 1
Set-Reg $p RestrictImplicitTextCollection 1
Set-Reg "$p\TrainedDataStore" HarvestContacts 0
Set-Reg 'HKCU:\Software\Microsoft\Input\TIPC' Enabled 0
Set-Reg 'HKCU:\Software\Microsoft\Personalization\Settings' AcceptedPrivacyPolicy 0

# 5. Учёт запусков программ
Set-Reg 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' Start_TrackProgs 0

# --- 6. Developer tools: telemetry opt-out via machine-wide environment variables
$optOut = @{
    POWERSHELL_TELEMETRY_OPTOUT = '1'   # PowerShell 7
    DOTNET_CLI_TELEMETRY_OPTOUT = '1'   # .NET SDK / CLI
    DO_NOT_TRACK                = '1'   # convention honoured by a number of CLI tools
}
foreach ($k in $optOut.Keys) {
    [Environment]::SetEnvironmentVariable($k, $optOut[$k], 'Machine')
}

# --- 7. Chrome policies (Chrome will show "Managed by your organization")
$p = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
Set-Reg $p MetricsReportingEnabled 0                  # usage statistics and crash reports
Set-Reg $p UrlKeyedAnonymizedDataCollectionEnabled 0  # "Make searches and browsing better"
Set-Reg $p DnsOverHttpsMode 'off' String              # use system DNS, so the DNS filter applies

# --- 8. Edge policies (only matter while Edge is installed)
$p = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
Set-Reg $p DiagnosticData 0
Set-Reg $p PersonalizationReportingEnabled 0
Set-Reg $p UserFeedbackAllowed 0

# --- 9. Do not auto-install vendor companion apps when a device is plugged in
Set-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Device Metadata' PreventDeviceMetadataFromNetwork 1

# --- 10. Driver vendors' "improvement programs": disable only what is actually present
$tasks    = 'StartAUEP', 'NvTmRep*', 'NvTmMon*', 'IntelSURQC*'
$services = 'NvTelemetryContainer', 'SystemUsageReportSvc_QUEENCREEK'
Get-ScheduledTask -TaskName $tasks -ErrorAction Ignore | ForEach-Object {
    Write-Host "Disabling task: $($_.TaskPath)$($_.TaskName)"; $_ | Disable-ScheduledTask | Out-Null
}
Get-Service -Name $services -ErrorAction Ignore | ForEach-Object {
    Write-Host "Disabling service: $($_.Name)"; $_ | Stop-Service -Force -ErrorAction Ignore
    $_ | Set-Service -StartupType Disabled
}
