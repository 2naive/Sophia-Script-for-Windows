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
