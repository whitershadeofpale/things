# search in IIS directories
Get-ChildItem "C:\inetpub" -Filter web.config -Recurse -Force -ErrorAction SilentlyContinue |
    Select-String -Pattern '<machineKey\b|validationKey=|decryptionKey='

# Check 64-bit ve 32-bit Machine.config files
$files = @(
    "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config",
    "$env:windir\Microsoft.NET\Framework\v4.0.30319\Config\machine.config"
)

foreach ($file in $files) {
    if (Test-Path $file) {
        Write-Host "`n$file"
        Select-String -Path $file -Pattern '<machineKey\b|validationKey=|decryptionKey='
    }
}
