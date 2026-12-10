<#
 Test-NemesIIS.ps1 - read-only check for CVE-2026-142748 (NemesIIS)
 Windows Server 2016 / 2019 / 2022 / 2025 (PowerShell 5.1+)

 Verdict is based on the file version of System.Web.dll (all four framework
 folders), NOT on Get-HotFix: the KB can be listed before the reboot while the
 old DLL is still in place.

 Local:   . .\Test-NemesIIS.ps1 ; Test-NemesIIS | Format-List
 Fleet:   . .\Test-NemesIIS.ps1
          $servers = Get-Content .\servers.txt
          Invoke-Command -ComputerName $servers -ScriptBlock ${function:Test-NemesIIS} |
            Select-Object * -ExcludeProperty PSComputerName,RunspaceId,PSShowComputerName |
            Export-Csv .\nemesiis-status.csv -NoTypeInformation -Encoding UTF8

 Thresholds come from third-party advisories that cite Microsoft's fixed builds.
 Verify them against the MSRC entry for CVE-2026-142748 before relying on them.
 Test on a single server first.
#>

function Test-NemesIIS {
    [CmdletBinding()] param()

    $cv    = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [int]$cv.CurrentBuild

    # OS build -> expected December 2026 KBs and fixed build of the 3.5 (2.0.50727) System.Web
    $map = @{
        14393 = @{ Name = 'Server 2016'; Kb = @('KB5134786','KB5137295'); Fix20 = '2.0.50727.8990' }
        17763 = @{ Name = 'Server 2019'; Kb = @('KB5137289','KB5137290'); Fix20 = '2.0.50727.9077' }
        20348 = @{ Name = 'Server 2022'; Kb = @('KB5137287','KB5137284'); Fix20 = '2.0.50727.9192' }
        26100 = @{ Name = 'Server 2025'; Kb = @('KB5137282');             Fix20 = '2.0.50727.9192' }
    }

    if (-not $map.ContainsKey($build)) {
        return [pscustomobject]@{
            Computer = $env:COMPUTERNAME; OS = $cv.ProductName; W3SVC = ''; KbFound = ''
            Reboot = ''; Verdict = 'UNKNOWN'; Detail = "OS build $build is not covered by this script"
        }
    }
    $m = $map[$build]

    # --- System.Web.dll in all four framework folders ---
    $folders = 'Framework64\v4.0.30319', 'Framework\v4.0.30319', 'Framework64\v2.0.50727', 'Framework\v2.0.50727'
    $results = foreach ($p in $folders) {
        $f = Join-Path $env:windir "Microsoft.NET\$p\System.Web.dll"
        if (-not (Test-Path -LiteralPath $f)) { continue }
        $vi  = (Get-Item -LiteralPath $f).VersionInfo
        $ver = [version]('{0}.{1}.{2}.{3}' -f $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart)

        # Fixed build per .NET Framework branch (identified by the DLL's own version)
        $fix = $null
        if     ($ver.Major -eq 2 -and $ver.Minor -eq 0)                                  { $fix = [version]$m.Fix20 }
        elseif ($ver.Major -eq 4 -and $ver.Minor -eq 7)                                  { $fix = [version]'4.7.4152.0' }
        elseif ($ver.Major -eq 4 -and $ver.Minor -eq 8 -and $ver.Build -lt 9000)         { $fix = [version]'4.8.4813.0' }   # 4.8
        elseif ($ver.Major -eq 4 -and $ver.Minor -eq 8)                                  { $fix = [version]'4.8.9366.0' }   # 4.8.1

        $state = if (-not $fix) { 'UNKNOWN' } elseif ($ver -ge $fix) { 'OK' } else { 'OLD' }
        [pscustomobject]@{ Folder = $p; Version = $ver; Required = $fix; State = $state }
    }

    # --- Supporting info: KB listed? reboot pending? IIS running? ---
    $kbHit = @(Get-HotFix -ErrorAction SilentlyContinue |
               Where-Object { $m.Kb -contains $_.HotFixID } |
               ForEach-Object { $_.HotFixID })

    $reboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
              (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')

    $svc = Get-Service W3SVC -ErrorAction SilentlyContinue

    # --- Verdict ---
    $old = @($results | Where-Object { $_.State -eq 'OLD' })
    $unk = @($results | Where-Object { $_.State -eq 'UNKNOWN' })

    $verdict =
        if     (-not $results)  { 'UNKNOWN' }
        elseif ($old.Count)     { if ($reboot -and $kbHit.Count) { 'PENDING REBOOT' } else { 'NOT PATCHED' } }
        elseif ($unk.Count)     { 'UNKNOWN' }
        elseif ($reboot)        { 'VERIFY (DLLs OK, reboot pending)' }
        else                    { 'PATCHED' }

    [pscustomobject]@{
        Computer = $env:COMPUTERNAME
        OS       = '{0} ({1}.{2})' -f $m.Name, $build, $cv.UBR
        W3SVC    = if ($svc) { [string]$svc.Status } else { 'not installed' }
        KbFound  = ($kbHit -join ',')
        Reboot   = $reboot
        Verdict  = $verdict
        Detail   = (($results | ForEach-Object {
                        '{0}: {1} -> {2} (need >= {3})' -f $_.Folder, $_.Version, $_.State, $_.Required
                    }) -join '; ')
    }
}

# Run directly when the script is executed (not dot-sourced)
if ($MyInvocation.InvocationName -ne '.') { Test-NemesIIS | Format-List }
