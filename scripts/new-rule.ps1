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

    $allowedDirection = @('Inbound', 'Outbound')
    $allowedAction = @('Allow', 'Block')
    $allowedProtocol = @('TCP', 'UDP', 'Any')
    $allowedProfile = @('Domain', 'Private', 'Public', 'Any')

    $name = [string]$payload.name
    if ([string]::IsNullOrWhiteSpace($name)) { Fail 'Name is required' }

    $direction = [string]$payload.direction
    $action = [string]$payload.action
    $protocol = [string]$payload.protocol
    $profile = [string]$payload.profile

    if ($allowedDirection -notcontains $direction) { Fail 'Invalid direction' }
    if ($allowedAction -notcontains $action) { Fail 'Invalid action' }
    if ($allowedProtocol -notcontains $protocol) { Fail 'Invalid protocol' }
    if ($allowedProfile -notcontains $profile) { Fail 'Invalid profile' }

    $params = @{
        DisplayName = $name
        Direction   = $direction
        Action      = $action
        Enabled     = $true
    }

    if ($payload.description) {
        $params['Description'] = [string]$payload.description
    }

    if ($profile -ne 'Any') {
        $params['Profile'] = $profile
    }

    if ($protocol -ne 'Any') {
        $params['Protocol'] = $protocol
    }

    $localPort = [string]$payload.localPort
    $remotePort = [string]$payload.remotePort

    if ($localPort -and $localPort -ne 'Any') {
        $params['LocalPort'] = $localPort
    }

    if ($remotePort -and $remotePort -ne 'Any') {
        $params['RemotePort'] = $remotePort
    }

    $existing = Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
    if ($existing) {
        Fail "A rule named '$name' already exists"
    }

    New-NetFirewallRule @params -ErrorAction Stop | Out-Null

    @{
        success = $true
        message = "Rule '$name' created successfully"
        name    = $name
    } | ConvertTo-Json -Compress
}
catch {
    Fail $_.Exception.Message
}
