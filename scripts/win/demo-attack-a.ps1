param([Parameter(Mandatory=$true)][string]$Gateway,[int]$Seconds=600)
& "$PSScriptRoot/demo-device.ps1" -Role A -Gateway $Gateway -Seconds $Seconds
