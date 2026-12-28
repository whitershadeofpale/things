$from = (Get-Date).AddDays(-30)
$to   = Get-Date

$rx = '(?i)machine.?key|validationkey|decryptionkey|AutoGenKeys|AutoGenKeyV4|NEMESIIS|__NEM_|findstr|appcmd|aspnet_regiis|vbc\.exe|msbuild\.exe|whoami|hostname|ipconfig|systeminfo|certutil|curl|schtasks|wmic'

Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 1
    StartTime = $from
    EndTime   = $to
} -ErrorAction SilentlyContinue |
ForEach-Object {
    $xml = [xml]$_.ToXml()
    $d = @{}

    foreach ($item in $xml.Event.EventData.Data) {
        $d[$item.Name] = $item.InnerText
    }

    [pscustomobject]@{
        TimeCreated       = $_.TimeCreated
        Image             = $d.Image
        CommandLine       = $d.CommandLine
        ParentImage       = $d.ParentImage
        ParentCommandLine = $d.ParentCommandLine
        ProcessGuid       = $d.ProcessGuid
        ParentProcessGuid = $d.ParentProcessGuid
    }
} |
Where-Object {
    $_.ParentImage -match '(?i)\\w3wp\.exe$' -or
    $_.Image -match '(?i)\\(cmd|powershell|findstr|find|reg|appcmd|aspnet_regiis|vbc|msbuild|certutil|curl|schtasks|wmic|whoami)\.exe$' -or
    $_.CommandLine -match $rx -or
    $_.ParentCommandLine -match $rx
} |
Sort-Object TimeCreated |
Format-List
