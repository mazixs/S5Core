Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Load the functions without running the VPN commands or reading a live session.
$scriptPath = Join-Path $PSScriptRoot '../s5vpn-win.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    (Resolve-Path $scriptPath).Path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
foreach ($function in $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst]
}, $false)) {
    . ([scriptblock]::Create($function.Extent.Text))
}

if ((Resolve-ServerIPv4 'localhost') -ne '127.0.0.1') {
    throw 'Expected an IPv4 loopback address for localhost.'
}
if ((Resolve-ServerIPv4 '192.0.2.12') -ne '192.0.2.12') {
    throw 'An IPv4 literal must keep its address.'
}
try {
    $null = Resolve-ServerIPv4 '::1'
    throw 'Expected the IPv6 literal to be rejected.'
} catch {
    if ($_.Exception.Message -notlike 'IPv6 server addresses are not supported*') { throw }
}

# Use a private test path containing wildcard characters. A literal state
# filename has to work even when a parent directory looks like a pattern.
$StateRoot = Join-Path ([IO.Path]::GetTempPath()) ("s5core-[test]-" + [Guid]::NewGuid().ToString("N"))
$StatePath = Join-Path $StateRoot 'state.clixml'
try {
    Export-State ([pscustomobject]@{ ServerPort = 1234 })
    Export-State ([pscustomobject]@{ ServerPort = 2345 })
    if ((Import-State).ServerPort -ne 2345) { throw 'Saved state did not survive replacement.' }
} finally {
    Remove-State
    if (Test-Path -LiteralPath $StateRoot) { [IO.Directory]::Delete($StateRoot, $false) }
}

$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
try {
    $listener.Start()
    Wait-TcpPort -TargetHost '127.0.0.1' -Port $listener.LocalEndpoint.Port -TimeoutSeconds 2
} finally {
    $listener.Stop()
}

# Exercise startup, rollback and status with in-memory routes and no network commands.
$Config = @{
    ServerHost = '192.0.2.12'; ServerPort = 28479; ClientListenAddr = '127.0.0.1:1080'
    ObfsPsk = 'x' * 32; ObfsMtu = 1400; ObfsMaxPadding = 0; ProxyUser = ''; ProxyPass = ''
    S5ClientExe = Join-Path $PSScriptRoot 's5client.exe'; RouteLanRanges = $false
    TunName = 'test'; TunIp = '198.18.0.1'; TunPrefixLength = 15; DnsServers = @('192.0.2.53')
}
$LogsRoot = $PSScriptRoot
$StatePath = 'fixture'
$routes = @{}
$gateway = '192.0.2.254'
$routes['192.0.2.12/32'] = [pscustomobject]@{ DestinationPrefix = '192.0.2.12/32'; InterfaceIndex = 5; NextHop = $gateway }
function Assert-Administrator {}
function New-DirectoryIfMissing {}
function Initialize-S5ClientBinary {}
function Initialize-Tun2SocksDependencies {}
function Get-PrimaryRoute { @{ InterfaceAlias = 'test'; InterfaceIndex = 5; Gateway = $gateway } }
function Export-State($State) {
    $script:saved = [Management.Automation.PSSerializer]::Deserialize(
        [Management.Automation.PSSerializer]::Serialize($State, 6))
}
function Import-State { $script:saved }
function Remove-State { $script:saved = $null }
function Start-ProcessWithEnvironment($Environment) {
    $script:childEnvironment = $Environment
    $script:childIngressRotation = $env:INGRESS_CAROUSEL
    $script:childIngressIps = $env:INGRESS_IPS
    [pscustomobject]@{ Id = 123; Path = 'test'; StartTime = Get-Date }
}
function Wait-TcpPort {}
function Start-Tun2Socks($State) { $State.TunInterfaceIndex = 6 }
function Set-TunInterface {}
function Set-PrimaryMetricForTunnel {}
function Disable-PhysicalIPv6 {}
function Restore-PrimaryMetric {}
function Restore-PhysicalIPv6 {}
function Set-DnsClientServerAddress {}
function Get-Process($Id) { if ($fakeProcess -and $fakeProcess.Id -eq $Id) { $fakeProcess } }
function Stop-Process($InputObject) { $script:stoppedProcess = $InputObject }
function Get-NetRoute($DestinationPrefix) {
    if (-not $DestinationPrefix) { @($routes.Values) }
    elseif ($routes.ContainsKey($DestinationPrefix)) { $routes[$DestinationPrefix] }
}
function New-NetRoute($DestinationPrefix, $InterfaceIndex, $NextHop, $RouteMetric) {
    if ($DestinationPrefix -eq $failedPrefix) { throw 'Route creation failed for test.' }
    if ($saved -and $DestinationPrefix -ne '0.0.0.0/0' -and
        $DestinationPrefix -notin @($saved.AddedRoutes | ForEach-Object DestinationPrefix)) {
        throw 'Route was added before recording it in saved state.'
    }
    $routes.Add($DestinationPrefix, [pscustomobject]@{
        DestinationPrefix = $DestinationPrefix; InterfaceIndex = $InterfaceIndex
        NextHop = $NextHop; InterfaceAlias = 'physical'; RouteMetric = $RouteMetric
    })
}
function Remove-NetRoute { process { $routes.Remove($_.DestinationPrefix) } }
function Get-NetAdapter {}
$routeOverride = $null
function Find-NetRoute($RemoteIPAddress) {
    [pscustomobject]@{ IPAddress = '192.0.2.90' }
    if ($routeOverride) { return $routeOverride }
    $routes["$RemoteIPAddress/32"]
}
$saved = $null
$failedPrefix = $null
$fakeProcess = $null
$stoppedProcess = $null
$originalFallbacks = $env:INGRESS_FALLBACKS
$originalRotation = $env:INGRESS_CAROUSEL
$originalIps = $env:INGRESS_IPS
$originalUrl, $originalHost, $originalName, $originalTransport = $env:WS_URL, $env:WS_HOST, $env:SERVER_NAME, $env:TRANSPORT
try {
    $env:TRANSPORT = 'auto'
    $env:INGRESS_FALLBACKS = $null
    $env:INGRESS_CAROUSEL = 'False'
    $env:INGRESS_IPS = 'ignored while rotation is off'
    $env:WS_HOST = $null
    $env:SERVER_NAME = $null
    $env:WS_URL = 'wss://localhost:8443/path%2Fpart?token=sample-marker&x=%2B'
    $display = @(Start-Tunnel 6>&1; Show-Status 6>&1) -join ' '
    if ($childEnvironment.WS_URL -cne 'wss://127.0.0.1:8443/path%2Fpart?token=sample-marker&x=%2B' -or
        $childEnvironment.WS_HOST -cne 'localhost:8443' -or $childEnvironment.SERVER_NAME -cne 'localhost' -or
        $childEnvironment.SERVER_ADDR -ne '192.0.2.12:28479') { throw 'Incorrect WSS routing or transport identity.' }
    if ($display -notmatch '127\.0\.0\.1:8443' -or $display.Contains('sample-marker') -or
        ($saved | ConvertTo-Json -Depth 4).Contains('sample-marker')) { throw 'Unexpected endpoint display or saved URL.' }
    if (-not $routes.ContainsKey('127.0.0.1/32') -or $saved.AddedRoutes.Count -ne 3) { throw 'Incorrect tunnel routes.' }
    Stop-TunnelInternal $saved
    if ($routes.Count -ne 1 -or -not $routes.ContainsKey('192.0.2.12/32')) { throw 'Original routes were not restored.' }

    $env:TRANSPORT = 'obfs'
    $env:WS_URL = 'wss://unused.invalid/ws'
    $env:INGRESS_FALLBACKS = '192.0.2.14, 192.0.2.15'
    $routes['192.0.2.15/32'] = [pscustomobject]@{ DestinationPrefix = '192.0.2.15/32'; InterfaceIndex = 5; NextHop = $gateway }
    $null = Start-Tunnel 6>&1
    if ($routes['192.0.2.14/32'].NextHop -ne $gateway -or
        ($saved.AddedRoutes.DestinationPrefix -join ',') -ne '192.0.2.14/32,0.0.0.0/1,128.0.0.0/1') {
        throw 'Ingress route did not use the physical gateway before the tunnel routes.'
    }
    $report = @(Show-IngressRouteStatus $saved 6>&1) -join ' '
    if ($report -notmatch 'uplink=3 other=0 own-tunnel=0 unknown=0' -or $report -match '192\.0\.2\.') {
        throw 'Ingress diagnostics missed an existing route or logged an address.'
    }
    $routeOverride = [pscustomobject]@{ DestinationPrefix = '0.0.0.0/1'; InterfaceIndex = 7; NextHop = '192.0.2.253' }
    if ((@(Show-IngressRouteStatus $saved -Starting 6>&1) -join ' ') -notmatch 'other=3') {
        throw 'An alternate uplink should warn without blocking intentional nested routing.'
    }
    Stop-TunnelInternal $saved
    $routeOverride.InterfaceIndex = 6
    try {
        $null = Start-Tunnel 6>&1
        throw 'A confirmed routing loop was accepted.'
    } catch { if ($_.Exception.Message -notlike 'An ingress routes back*') { throw } }
    if ($saved -or $routes.Count -ne 2) { throw 'Ingress loop rollback was incomplete.' }
    $routeOverride = $null
    $failedPrefix = '0.0.0.0/1'
    try {
        $null = Start-Tunnel 6>&1
        throw 'Expected a route error.'
    } catch { if ($_.Exception.Message -ne 'Route creation failed for test.') { throw } }
    if ($routes.Count -ne 2 -or -not $routes.ContainsKey('192.0.2.12/32') -or -not $routes.ContainsKey('192.0.2.15/32')) {
        throw 'Failed startup did not restore existing ingress routes.'
    }
    $failedPrefix = $null

    $routes['0.0.0.0/0'] = [pscustomobject]@{
        DestinationPrefix = '0.0.0.0/0'; InterfaceIndex = 5; NextHop = $gateway; RouteMetric = 10; InterfaceAlias = 'physical'
    }
    $null = Start-Tunnel 6>&1
    if ($routes.ContainsKey('0.0.0.0/0') -or $saved.SavedDefaultRoutes.Count -ne 1) {
        throw 'Full tunnel failed to remove and record the original default route.'
    }
    $failedPrefix = '0.0.0.0/0'
    try {
        Stop-Tunnel
        throw 'Failed restoration was reported as success.'
    } catch { if ($_.Exception.Message -notlike 'Failed to restore default route*') { throw } }
    if (-not $saved -or -not $routes.ContainsKey('128.0.0.0/1')) {
        throw 'Failed restoration lost its journal or disabled the tunnel.'
    }
    try {
        Start-Tunnel
        throw 'Start overwrote a recoverable journal.'
    } catch { if ($_.Exception.Message -notlike 'Saved tunnel state exists*') { throw } }
    $failedPrefix = $null
    $null = Stop-Tunnel 6>&1
    if ($saved -or -not $routes.ContainsKey('0.0.0.0/0') -or $routes.ContainsKey('0.0.0.0/1') -or
        $routes.ContainsKey('128.0.0.0/1')) {
        throw 'Retry did not complete restoration and clear the journal.'
    }
    $routes.Remove('0.0.0.0/0')
    $tooMany = (1..9 | ForEach-Object { "192.0.2.$_" }) -join ','
    foreach ($bad in '::1', 'not-an-ip', '192.0.2.014', '0.0.0.0', '239.0.0.1', '192.0.2.12', '192.0.2.14,192.0.2.14', '192.0.2.14,', $tooMany) {
        $env:INGRESS_FALLBACKS = $bad
        $childEnvironment = $null
        try {
            $null = Start-Tunnel 6>&1
            throw 'Invalid fallback accepted.'
        } catch { if ($_.Exception.Message -notlike 'INGRESS_FALLBACKS*') { throw } }
        if ($null -ne $childEnvironment -or $saved -or $routes.Count -ne 2) { throw 'Invalid ingress changed tunnel state.' }
    }

    $env:INGRESS_CAROUSEL = 'True'
    $env:INGRESS_FALLBACKS = $null
    $env:TRANSPORT = 'ws'
    $Config.ServerHost = 'localhost'
    $env:WS_URL = 'wss://localhost:8443/path%2Fpart?token=sample-marker&x=%2B'
    $env:INGRESS_IPS = '192.0.2.14'
    $null = Start-Tunnel 6>&1
    if ($routes.ContainsKey('127.0.0.1/32') -or $routes['192.0.2.14/32'].NextHop -ne $gateway -or
        ($saved.AddedRoutes.DestinationPrefix -join ',') -ne '192.0.2.14/32,0.0.0.0/1,128.0.0.0/1') {
        throw 'A one-address rotation pool must pin only the address it dials.'
    }
    if ($childIngressRotation -cne 'True' -or $childIngressIps -cne '192.0.2.14' -or
        $childEnvironment.WS_URL -cne 'wss://127.0.0.1:8443/path%2Fpart?token=sample-marker&x=%2B' -or
        $childEnvironment.WS_HOST -cne 'localhost:8443' -or $childEnvironment.SERVER_NAME -cne 'localhost') {
        throw 'Rotation lost the inherited settings or original WSS identity.'
    }
    Stop-TunnelInternal $saved

    $Config.ServerHost = '192.0.2.12'
    $env:TRANSPORT = 'obfs'
    $env:INGRESS_CAROUSEL = '1'
    $env:INGRESS_IPS = '192.0.2.12,192.0.2.15,192.0.2.14,192.0.2.16,192.0.2.17,192.0.2.18,192.0.2.19,192.0.2.20'
    $null = Start-Tunnel 6>&1
    $expectedRoutes = '192.0.2.14/32,192.0.2.16/32,192.0.2.17/32,192.0.2.18/32,192.0.2.19/32,192.0.2.20/32,0.0.0.0/1,128.0.0.0/1'
    if (($saved.AddedRoutes.DestinationPrefix -join ',') -ne $expectedRoutes -or $routes['192.0.2.20/32'].NextHop -ne $gateway) {
        throw 'The eight-address pool must pin all IPs before creating the tunnel routes.'
    }
    Stop-TunnelInternal $saved
    $failedPrefix = '128.0.0.0/1'
    try {
        $null = Start-Tunnel 6>&1
        throw 'Expected a route error.'
    } catch { if ($_.Exception.Message -ne 'Route creation failed for test.') { throw } }
    if ($routes.Count -ne 2 -or -not $routes.ContainsKey('192.0.2.12/32') -or -not $routes.ContainsKey('192.0.2.15/32')) {
        throw 'Rotation rollback lost an existing route or kept one of its own.'
    }
    $failedPrefix = $null

    foreach ($bad in $null, ' ', '::1', 'not-an-ip', '192.0.2.014', '0.0.0.0', '239.0.0.1', '192.0.2.14,192.0.2.14', '192.0.2.14,', $tooMany) {
        $env:INGRESS_IPS = $bad
        $childEnvironment = $null
        try {
            $null = Start-Tunnel 6>&1
            throw 'Invalid rotation pool accepted.'
        } catch { if ($_.Exception.Message -notlike 'INGRESS_IPS*') { throw } }
        if ($null -ne $childEnvironment -or $saved -or $routes.Count -ne 2) { throw 'Invalid rotation changed tunnel state.' }
    }
    $env:INGRESS_IPS = '192.0.2.14'
    $env:INGRESS_CAROUSEL = 'TrUe'
    try {
        $null = Start-Tunnel 6>&1
        throw 'Invalid rotation flag accepted.'
    } catch { if ($_.Exception.Message -notlike 'INGRESS_CAROUSEL*boolean*') { throw } }
    $env:INGRESS_CAROUSEL = 't'
    $env:INGRESS_FALLBACKS = '192.0.2.15'
    try {
        $null = Start-Tunnel 6>&1
        throw 'Conflicting fallback accepted.'
    } catch { if ($_.Exception.Message -notlike 'INGRESS_CAROUSEL*INGRESS_FALLBACKS*') { throw } }
    $env:INGRESS_FALLBACKS = $null
    $env:TRANSPORT = 'auto'
    $env:WS_URL = 'wss://127.0.0.1:8443/ws'
    try {
        $null = Start-Tunnel 6>&1
        throw 'Different WSS baseline accepted.'
    } catch { if ($_.Exception.Message -notlike 'INGRESS_CAROUSEL*WS_URL*SERVER_ADDR*') { throw } }
    if ($null -ne $childEnvironment -or $saved -or $routes.Count -ne 2) { throw 'Rejected option changed tunnel state.' }

    $env:INGRESS_CAROUSEL = 'false'
    $env:INGRESS_FALLBACKS = '192.0.2.14'
    try {
        $null = Start-Tunnel 6>&1
        throw 'Different fallback WSS baseline accepted.'
    } catch { if ($_.Exception.Message -notlike 'INGRESS_FALLBACKS*WS_URL*SERVER_ADDR*') { throw } }
    if ($null -ne $childEnvironment -or $saved -or $routes.Count -ne 2) { throw 'Rejected fallback changed tunnel state.' }
    $Config.ServerHost = 'localhost'
    $env:WS_URL = 'ws://localhost:8443/path%2Fpart?x=%2B'
    $null = Start-Tunnel 6>&1
    if ($childEnvironment.WS_URL -cne 'ws://127.0.0.1:8443/path%2Fpart?x=%2B' -or
        $childEnvironment.WS_HOST -cne 'localhost:8443' -or
        ($saved.AddedRoutes.DestinationPrefix -join ',') -ne '127.0.0.1/32,192.0.2.14/32,0.0.0.0/1,128.0.0.0/1') {
        throw 'Plain WebSocket fallback lost endpoint identity or routes.'
    }
    Stop-TunnelInternal $saved

    $env:WS_HOST = 'http.example.test:8443'
    $env:SERVER_NAME = 'tls.example.test'
    $wss = Resolve-WssEndpoint 'wss://same.example.test/' 'same.example.test' '192.0.2.12'
    if ($wss.Port -ne 443 -or $wss.IP -ne '192.0.2.12' -or $wss.Environment.Count -ne 1) {
        throw 'Same-host selection or explicit Host/SNI overrides changed.'
    }
    if (Resolve-WssEndpoint 'ws://same.example.test/' 'same.example.test' '192.0.2.12') { throw 'Plain WS changed.' }
    foreach ($bad in 'https://localhost/', 'wss://user:sample-marker@localhost/', 'wss://localhost/#sample-marker', 'wss://localhost:999999/') {
        try {
            $null = Resolve-WssEndpoint $bad 'localhost' '127.0.0.1'
            throw 'Invalid endpoint was accepted.'
        } catch {
            if ($_.Exception.Message -notlike 'WS_URL*' -or $_.Exception.Message.Contains('sample-marker')) { throw }
        }
    }
} finally {
    $env:INGRESS_FALLBACKS = $originalFallbacks
    $env:INGRESS_CAROUSEL = $originalRotation
    $env:INGRESS_IPS = $originalIps
    $env:WS_URL, $env:WS_HOST, $env:SERVER_NAME, $env:TRANSPORT = $originalUrl, $originalHost, $originalName, $originalTransport
}

$fakeProcess = [pscustomobject]@{
    Id = 4321; ProcessName = 'tun2socks-windows-amd64'; Path = 'C:\Tools\tun2socks-windows-amd64.exe'; StartTime = Get-Date
}
$fakeProcess | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { param($timeout) $true }
$owned = [pscustomobject]@{
    Tun2SocksPid = $fakeProcess.Id; Tun2SocksPath = $fakeProcess.Path
    Tun2SocksStarted = $fakeProcess.StartTime.ToUniversalTime().ToString('o')
    S5ClientPid = $null
}
Stop-ManagedProcesses $owned
if ($stoppedProcess -ne $fakeProcess) { throw 'The packaged tun2socks process was not stopped.' }
$stoppedProcess = $null
$owned.Tun2SocksStarted = $fakeProcess.StartTime.AddSeconds(-1).ToUniversalTime().ToString('o')
$null = Stop-ManagedProcesses $owned 6>&1
if ($stoppedProcess) { throw 'A recycled PID was stopped.' }
