#Requires -RunAsAdministrator
param([switch]$ShowKeys)

Import-Module WebAdministration
Add-Type -AssemblyName System.Web

function Format-Key($k) {
    if ($ShowKeys -or $k -like 'AutoGenerate*') { return $k }
    '{0}... ({1} karakter)' -f $k.Substring(0, [Math]::Min(8, $k.Length)), $k.Length
}

$targets = foreach ($site in Get-Website) {
    [pscustomobject]@{ Site = $site.Name; Path = '/'; Physical = $site.PhysicalPath }
    foreach ($app in Get-WebApplication -Site $site.Name) {
        [pscustomobject]@{ Site = $site.Name; Path = $app.path; Physical = $app.PhysicalPath }
    }
}

foreach ($t in $targets) {
    try {
        $cfg = [System.Web.Configuration.WebConfigurationManager]::OpenWebConfiguration($t.Path, $t.Site)
        $mk  = $cfg.GetSection('system.web/machineKey')

        [pscustomobject]@{
            Site          = $t.Site
            Uygulama      = $t.Path
            FizikselYol   = [Environment]::ExpandEnvironmentVariables($t.Physical)
            ValidationKey = Format-Key $mk.ValidationKey
            DecryptionKey = Format-Key $mk.DecryptionKey
            Validation    = $mk.ValidationAlgorithm
            Decryption    = $mk.Decryption
            Sifreli       = $mk.SectionInformation.IsProtected
            Kaynak        = if ($mk.ElementInformation.Source) { $mk.ElementInformation.Source } else { 'varsayilan / miras' }
        }
    }
    catch {
        Write-Warning "$($t.Site)$($t.Path): $($_.Exception.Message)"
    }
}
