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

    $newStatus = 'Disabled'
    if ($rule.Enabled -eq $true) {
        Disable-NetFirewallRule -DisplayName $name -ErrorAction Stop | Out-Null
        $newStatus = 'Disabled'
    }
    else {
        Enable-NetFirewallRule -DisplayName $name -ErrorAction Stop | Out-Null
        $newStatus = 'Enabled'
    }

    @{
        success = $true
        name    = $name
        status  = $newStatus
        message = "Rule '$name' is now $newStatus"
    } | ConvertTo-Json -Compress
}
catch {
    Fail $_.Exception.Message
}
