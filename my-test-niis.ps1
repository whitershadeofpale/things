Write-Host "[1] Enumerating IIS sites..." -ForegroundColor Cyan
$sites = Get-IISSite
foreach ($site in $sites) {
    Write-Host "Site: $($site.name) - ID: $($site.id)"
}

$logpaths = @()
Write-Host "[2] Enumerating log paths..." -ForegroundColor Cyan
foreach ($site in $sites) {
    $logpath = [Environment]::ExpandEnvironmentVariables($site.logFile.directory)
    if (Test-Path (Join-Path $logpath "W3SVC${$site.id}")) {
        $logpaths += $logpath
    }
    elseif (Test-Path $logpath) {
        if ($logpaths -notcontains ($logpath)) {
            $logpaths += $logpath
        }
    }
    elseif ([string]::IsNullOrEmpty($logpath)) {
        Write-Warning "Log path for site '$($site.name)' is empty or null."
    }
    else {
        Write-Warning "Invalid path '$logpath' for site '$($site.name)'."
    }
}
$logpaths

$logfiles = Get-ChildItem -Path $logpaths -File -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt (Get-Date -Date "2026-12-02") } 
Write-Host "Total of $($logfiles.Count) log files found." -ForegroundColor Green

Write-Host "[3] Searching log files for suspicious patterns..." -ForegroundColor Cyan
foreach ($logfile in $logfiles) {
    $bFound = Select-String -Path $logfile.FullName -Pattern "winsxs|nemesiis|webadmin|\\(\.){2,}\\|\(S\(|\(X\("
    $bFound | Select-Object -Unique -Property Path, @{Name="Found";Expression={$_.Matches.Value}} | Format-Table -AutoSize -Wrap
}

Write-Host "[4] Searching shell starts..." -ForegroundColor Cyan
$ShellsProcStart = Get-WinEvent -FilterHashtable @{Logname="*Sysmon/Operational";Id=1;StartTime=(Get-Date).AddDays(-1)} -ErrorAction SilentlyContinue | 
    Where-Object { $_.Properties[4].Value -match "\\(cmd|powershell)\.exe" -and $_.Properties[20].Value -match "w3wp" } |
        Select-Object TimeCreated, @{Name="Process";Expression={$_.Properties[4].Value}}, @{Name="Parent";Expression={$_.Properties[20].Value}}

$ShellsProcStart | Format-Table -AutoSize -Wrap

Write-Host "[5] Searching for new files..." -ForegroundColor Cyan
$NewFiles = Get-WinEvent -FilterHashtable @{Logname="*Sysmon/Operational";Id=11;StartTime=(Get-Date).AddDays(-1)} -ErrorAction SilentlyContinue |
    Where-Object { $_.Properties[5].Value -match ".asp|.aspx" -and $_.Properties[5].Value -match ([regex]::Escape($logpaths -join "|")) } | 
        Select-Object TimeCreated, @{Name="File";Expression={$_.Properties[5].Value}}, @{Name="Creator";Expression={$_.Properties[4].Value}} 

$NewFiles | Format-Table -AutoSize -Wrap
