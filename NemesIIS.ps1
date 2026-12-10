Get-ComputerInfo | Select-Object WindowsProductName, WindowsVersion, OsBuildNumber
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR

Write-Host "Hotfixes:"
Write-Host "---------"
Get-HotFix -Id KB5137282,KB5137287,KB5137284,KB5137295,KB5134786,KB5137289,KB5137290KB5137287 -ErrorAction SilentlyContinue

Write-Host ".NET 4.x versions (528040+ = 4.8, 533320+ = 4.8.1):"
Write-Host "---------------------------------------------------"
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' | Select-Object Version, Release


Write-Host "File versions:"
Write-Host "--------------"
$w = "$env:windir\Microsoft.NET"
foreach ($p in "Framework64\v4.0.30319","Framework64\v2.0.50727","Framework\v4.0.30319","Framework\v2.0.50727") {
    $f = Join-Path $w "$p\System.Web.dll"
    if (Test-Path $f) { "{0}  ->  {1}" -f $p, (Get-Item $f).VersionInfo.FileVersion }
}
