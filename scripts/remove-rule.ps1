param([string]$PayloadPath)

$ErrorActionPreference = 'Stop'

function Fail($msg) {
    @{ error = $msg } | ConvertTo-Json -Compress
    exit 1
}

try {
    if (-not (Test-Path -LiteralPath $PayloadPath)) {
        Fail 'Payload file not found'
    }

    $payload = Get-Content -LiteralPath $PayloadPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $name = [string]$payload.name

    if ([string]::IsNullOrWhiteSpace($name)) {
        Fail 'Rule name is required'
    }

    $rule = Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
    if (-not $rule) {
        Fail "Rule '$name' was not found"
    }

    Remove-NetFirewallRule -DisplayName $name -Confirm:$false -ErrorAction Stop

    @{
        success = $true
        message = "Rule '$name' deleted successfully"
    } | ConvertTo-Json -Compress
}
catch {
    Fail $_.Exception.Message
}
