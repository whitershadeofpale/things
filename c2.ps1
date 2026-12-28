$ir = 'C:\IR'; New-Item $ir -ItemType Directory -Force | Out-Null
wevtutil epl Microsoft-Windows-Sysmon/Operational "$ir\sysmon.evtx"
foreach ($f in 'Framework','Framework64') {
  $src = "$env:SystemRoot\Microsoft.NET\$f\v4.0.30319\Temporary ASP.NET Files"
  if (Test-Path $src) { robocopy $src "$ir\cache_$f" /E /COPY:DAT /DCOPY:T | Out-Null }
}

# Logun en eski kaydı saldırıdan önce mi?
(Get-WinEvent -Path "$ir\sysmon.evtx" -Oldest -MaxEvents 1).TimeCreated

# w3wp ve alt süreç ağacının izleri
$ir = 'C:\IR'
$tree = @{}
# XML'de geçersiz karakterler (ham ya da &#x5; biçiminde)
$bad = '[\x00-\x08\x0B\x0C\x0E-\x1F]|&#x0*([0-8BCEF]|1[0-9A-F]);'

Get-WinEvent -Path "$ir\sysmon.evtx" -Oldest | ForEach-Object {
  $raw = $_.ToXml()
  $h = @{ Id = $_.Id; KontrolKarakteri = ($raw -match $bad) }
  ([xml]($raw -replace $bad, '?')).Event.EventData.Data |
    ForEach-Object { $h[$_.Name] = $_.'#text' }

  $hit = $h.Image -like '*\w3wp.exe' -or $h.ParentImage -like '*\w3wp.exe' -or
         $h.TargetImage -like '*\w3wp.exe' -or
         ($h.ParentProcessGuid -and $tree[$h.ParentProcessGuid]) -or
         ($h.ProcessGuid -and $tree[$h.ProcessGuid])
  if ($hit) {
    if ($h.Id -eq 1) { $tree[$h.ProcessGuid] = $true }
    [pscustomobject]$h | Select-Object UtcTime,Id,Image,ParentImage,CommandLine,
      TargetFilename,SourceImage,QueryName,DestinationIp,KontrolKarakteri
  }
} | Export-Csv "$ir\w3wp.csv" -NoTypeInformation -Encoding UTF8

# Enjeksiyon izi taşıyan derleme kayıtları
Get-ChildItem "$ir\cache_*" -Recurse -Filter *.compiled |
  Select-String -Encoding UTF8 -Pattern 'virtualPath="[^"]*(&quot;|&#x[AD];|[\u2028\u2029\u0085\u201C\u201D\uFF02])' |
  Select-Object Path

# Sysmon'un kaçırdığı dosya değişiklikleri (diğer site köklerini de ekleyin)
Get-ChildItem C:\inetpub -Recurse -Include *.aspx,*.ashx,*.asmx,*.config -ErrorAction SilentlyContinue |
  Where-Object { $_.CreationTime -ge '2026-12-08' -or $_.LastWriteTime -ge '2026-12-08' } |
  Select-Object FullName,CreationTime,LastWriteTime
