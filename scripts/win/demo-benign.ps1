param([Parameter(Mandatory=$true)][string]$Gateway,[int]$Seconds=600)
& "$PSScriptRoot/demo-device.ps1" -Role benign -Gateway $Gateway -Seconds $Seconds
