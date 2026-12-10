Write-Host "Hotfixes:"
Write-Host "---------"
Get-HotFix -Id KB5137287,KB5137284 -ErrorAction SilentlyContinue

Write-Host ".NET 4.x versions (528040+ = 4.8, 533320+ = 4.8.1):"
Write-Host "---------------------------------------------------"
(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release

Write-Host "File versions:"
Write-Host "--------------"
$w = "$env:windir\Microsoft.NET"
foreach ($p in "Framework64\v4.0.30319","Framework64\v2.0.50727","Framework\v4.0.30319","Framework\v2.0.50727") {
    $f = Join-Path $w "$p\System.Web.dll"
    if (Test-Path $f) { "{0}  ->  {1}" -f $p, (Get-Item $f).VersionInfo.FileVersion }
}
