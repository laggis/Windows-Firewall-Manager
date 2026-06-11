param([string]$PayloadPath)

$ErrorActionPreference = 'Stop'

try {
    # Fetch all rules and all port filters in just TWO bulk queries,
    # then join them in-memory by InstanceID. This replaces the old
    # per-rule Get-NetFirewallPortFilter call that did N+1 round-trips
    # to WMI/CIM — the root cause of the slow load with many rules.

    # --- Bulk query 1: all rules ---
    $allRules = @(Get-NetFirewallRule -ErrorAction Stop)

    # --- Bulk query 2: all port filters, indexed by InstanceID ---
    $portIndex = @{}
    Get-NetFirewallPortFilter -All -ErrorAction SilentlyContinue | ForEach-Object {
        # InstanceID on the port filter matches the parent rule's InstanceID
        if ($_.InstanceID) {
            $portIndex[$_.InstanceID] = $_
        }
    }

    # --- Join in memory ---
    $rules = [System.Collections.Generic.List[object]]::new()

    foreach ($rule in $allRules) {
        $pf = $portIndex[$rule.InstanceID]

        $protocol   = 'Any'
        $localPort  = 'Any'
        $remotePort = 'Any'

        if ($pf) {
            if ($pf.Protocol   -and $pf.Protocol   -ne 'Any') { $protocol   = [string]$pf.Protocol   }
            if ($pf.LocalPort  -and $pf.LocalPort  -ne 'Any') { $localPort  = [string]$pf.LocalPort  }
            if ($pf.RemotePort -and $pf.RemotePort -ne 'Any') { $remotePort = [string]$pf.RemotePort }
        }

        $isEnabled = ($rule.Enabled -eq 'True')

        $rules.Add([ordered]@{
            Name       = [string]$rule.DisplayName
            Direction  = [string]$rule.Direction
            Action     = [string]$rule.Action
            Protocol   = $protocol
            LocalPort  = $localPort
            RemotePort = $remotePort
            Status     = if ($isEnabled) { 'Enabled' } else { 'Disabled' }
            Enabled    = $isEnabled
        })
    }

    $rules | ConvertTo-Json -Depth 4 -Compress
}
catch {
    @{ error = $_.Exception.Message } | ConvertTo-Json -Compress
    exit 1
}
