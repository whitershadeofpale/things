
<#
.SYNOPSIS
    IIS loglarında NemesIIS (CVE-2026-142748) saldırı izlerini arar.

.DESCRIPTION
    IIS W3C log dosyalarını tarar.
    Şüpheli URI ve query string değerlerini analiz eder.
    Bulguları CSV dosyasına kaydeder.

.NOTES
    PowerShell 5.1 uyumludur.
    Salt okunur çalışır.
    IIS loglarının UTC tarih/saat bilgilerini kullanır.
#>

param(
    [string]$LogRoot = "$env:SystemDrive\inetpub\logs\LogFiles",

    [datetime]$Since = [datetime]'2026-12-08',

    [string]$OutFile = ".\NemesIIS-Findings.csv"
)

$ErrorActionPreference = "Stop"

# --------------------------------------------------
# NemesIIS göstergeleri
# --------------------------------------------------

$patterns = @(
    @{
        Name = "Exploit_Request"
        Severity = "CRITICAL"
        Regex = '^/:\u201D,1\)'
    },
    @{
        Name = "Encoded_Exploit_Request"
        Severity = "CRITICAL"
        Regex = '%E2%80%9D,1\)'
    },
    @{
        Name = "VB_Code_Injection"
        Severity = "CRITICAL"
        Regex = 'Shared[+\s]Sub[+\s]New.*HttpContext\.Current\.Response'
    },
    @{
        Name = "VB_Compiler_Directive"
        Severity = "HIGH"
        Regex = 'Sub[+\s]R\(__ctrl\).*#Const[+\s]P=1'
    },
    @{
        Name = "WinSxS_Traversal"
        Severity = "HIGH"
        Regex = '(/\.\.\.){7,8}/Windows/WinSxS/[^/]*aspnet_webadmin_b03f5f7f11d50a3a[^/]*/default\.aspx'
    },
    @{
        Name = "WinSxS_Reference"
        Severity = "HIGH"
        Regex = 'Windows/WinSxS/.*aspnet_webadmin.*default\.aspx'
    },
    @{
        Name = "Command_Output_File"
        Severity = "HIGH"
        Regex = 'o_[a-z0-9]{6}\.txt'
    },
    @{
        Name = "Unicode_Quote"
        Severity = "MEDIUM"
        Regex = '%E2%80%9[CD]|%EF%BC%82'
    },
    @{
        Name = "Unicode_Line_Separator"
        Severity = "MEDIUM"
        Regex = '%E2%80%A[89]'
    },
    @{
        Name = "Cookieless_Session"
        Severity = "MEDIUM"
        Regex = '/\([XS]\([^)]*\)\)'
    },
    @{
        Name = "Multiple_Dot_Segments"
        Severity = "MEDIUM"
        Regex = '(/\.\.\.){3,}'
    }
)

# --------------------------------------------------
# Log dosyalarını bul
# --------------------------------------------------

if (!(Test-Path -LiteralPath $LogRoot)) {
    throw "Log dizini bulunamadı: $LogRoot"
}

$files = Get-ChildItem -LiteralPath $LogRoot -Filter "*.log" -File -Recurse

$findings = New-Object System.Collections.Generic.List[object]

$scanned = 0
$matched = 0

Write-Host "`nNemesIIS taraması başlatıldı..." -ForegroundColor Cyan
Write-Host "Log dizini : $LogRoot"
Write-Host "Başlangıç  : $Since"
Write-Host "Dosya sayısı: $($files.Count)`n"

# --------------------------------------------------
# IIS W3C log analizi
# --------------------------------------------------

foreach ($file in $files) {

    Write-Host "Taranıyor: $($file.FullName)" -ForegroundColor DarkGray

    $fieldNames = $null

    foreach ($line in [System.IO.File]::ReadLines($file.FullName)) {

        if ($line.StartsWith("#Fields:")) {

            $fieldNames = ($line.Substring(8).Trim() -split '\s+')
            continue
        }

        if ($line.StartsWith("#") -or !$fieldNames) {
            continue
        }

        $values = $line.Trim() -split '\s+'

        if ($values.Count -ne $fieldNames.Count) {
            continue
        }

        $record = @{}

        for ($i = 0; $i -lt $fieldNames.Count; $i++) {
            $record[$fieldNames[$i]] = $values[$i]
        }

        # Tarih filtresi

        if (!$record.ContainsKey("date") -or
            !$record.ContainsKey("time")) {
            continue
        }

        try {
            $logDate = [datetime]::ParseExact(
                "$($record['date']) $($record['time'])",
                "yyyy-MM-dd HH:mm:ss",
                [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::AssumeUniversal
            )
        }
        catch {
            continue
        }

        if ($logDate -lt $Since) {
            continue
        }

        $scanned++

        # İlgili alanlar

        $uri = $record["cs-uri-stem"]
        $query = $record["cs-uri-query"]
        $agent = $record["cs(User-Agent)"]

        if (!$uri -or $uri -eq "-") {
            continue
        }

        if (!$query -or $query -eq "-") {
            $query = ""
        }

        if (!$agent -or $agent -eq "-") {
            $agent = ""
        }

        $combined = "$uri`?$query"

        # URL normalizasyonu
        # Orijinal URI de ayrıca saklanır.

        $decoded = $combined.Replace("+", " ")

        try {
            $decoded = [uri]::UnescapeDataString($decoded)
        }
        catch {}

        $signals = New-Object System.Collections.Generic.List[string]

        $highestSeverity = "MEDIUM"

        # Bilinen saldırı desenleri

        foreach ($pattern in $patterns) {

            if (
                $combined -match $pattern.Regex -or
                $decoded -match $pattern.Regex
            ) {

                $signals.Add($pattern.Name)

                if ($pattern.Severity -eq "CRITICAL") {
                    $highestSeverity = "CRITICAL"
                }
                elseif (
                    $pattern.Severity -eq "HIGH" -and
                    $highestSeverity -ne "CRITICAL"
                ) {
                    $highestSeverity = "HIGH"
                }
            }
        }

        # Uzun URI kontrolü

        if ($uri.Length -gt 259) {

            $signals.Add("Long_URI")

            if ($highestSeverity -eq "MEDIUM") {
                $highestSeverity = "HIGH"
            }
        }

        # Uzun URI + User-Agent eksikliği

        if (
            $uri.Length -ge 240 -and
            $uri.Length -le 300 -and
            !$agent
        ) {
            $signals.Add("Long_URI_Without_UserAgent")
        }

        if ($signals.Count -eq 0) {
            continue
        }

        $matched++

        # Sonuç nesnesi

        $findings.Add([PSCustomObject]@{

            DateTime = $logDate.ToString("yyyy-MM-dd HH:mm:ss")

            Computer = $env:COMPUTERNAME

            SourceIP = $record["c-ip"]

            Method = $record["cs-method"]

            URI = $uri

            Query = $query

            Status = $record["sc-status"]

            SubStatus = $record["sc-substatus"]

            Win32Status = $record["sc-win32-status"]

            UserAgent = $agent

            Severity = $highestSeverity

            Indicators = ($signals -join ";")

            LogFile = $file.FullName
        })

        Write-Host (
            "[{0}] {1} - {2} - {3}" -f
            $highestSeverity,
            $record["c-ip"],
            $uri,
            ($signals -join ",")
        ) -ForegroundColor Yellow
    }
}

# --------------------------------------------------
# CSV raporu
# --------------------------------------------------

if ($findings.Count -gt 0) {

    $findings |
        Sort-Object DateTime |
        Export-Csv -LiteralPath $OutFile `
            -NoTypeInformation -Encoding UTF8

    # Kaynak IP bazında özet

    $summaryFile = [System.IO.Path]::ChangeExtension(
        $OutFile, "IP-Summary.csv"
    )

    $findings |
        Group-Object SourceIP |
        ForEach-Object {

            [PSCustomObject]@{
                SourceIP = $_.Name
                RequestCount = $_.Count
                FirstSeen = ($_.Group |
                    Sort-Object DateTime |
                    Select-Object -First 1).DateTime
                LastSeen = ($_.Group |
                    Sort-Object DateTime -Descending |
                    Select-Object -First 1).DateTime
                Indicators = (
                    $_.Group.Indicators |
                    ForEach-Object { $_ -split ";" } |
                    Sort-Object -Unique
                ) -join ";"
            }

        } |
        Sort-Object RequestCount -Descending |
        Export-Csv -LiteralPath $summaryFile `
            -NoTypeInformation -Encoding UTF8

    Write-Host "`nBULGULAR BULUNDU!" -ForegroundColor Red
    Write-Host "Detay raporu : $OutFile"
    Write-Host "IP özeti     : $summaryFile"
}
else {
    Write-Host "`nBelirtilen desenlerle eşleşen kayıt bulunamadı." `
        -ForegroundColor Green
}

# --------------------------------------------------
# Genel sonuç
# --------------------------------------------------

Write-Host "`n--------------- SONUÇ ---------------"
Write-Host "Taranan kayıt : $scanned"
Write-Host "Eşleşen kayıt : $matched"
Write-Host "Log dosyası   : $($files.Count)"
Write-Host "-------------------------------------"
