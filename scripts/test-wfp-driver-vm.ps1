# Opt-in acceptance for an already signed registration-only driver.
# Never modifies signing policy, Defender, Secure Boot, firewall, DNS, routes or VPN.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$DriverPath,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSha256,
    [Parameter(Mandatory)][string]$NetworkLabPath,
    [Parameter(Mandatory)][string]$ReportPath,
    [switch]$DisposableVm
)
$ErrorActionPreference = 'Stop'
if (-not $DisposableVm) { throw 'Explicit -DisposableVm required. Do not run on a production PC.' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Elevated VM shell required' }
$driver = (Resolve-Path -LiteralPath $DriverPath).Path
$lab = (Resolve-Path -LiteralPath $NetworkLabPath).Path
$report = [IO.Path]::GetFullPath($ReportPath)
if ([IO.Path]::GetExtension($driver) -ne '.sys' -or [IO.Path]::GetExtension($lab) -ne '.exe' -or
    $driver.Contains('"') -or (Test-Path -LiteralPath $report)) { throw 'Invalid input or report already exists' }
if ((Get-FileHash -LiteralPath $driver -Algorithm SHA256).Hash -ne $ExpectedSha256) { throw 'Driver SHA256 mismatch' }
$signature = Get-AuthenticodeSignature -LiteralPath $driver
if ($signature.Status -ne 'Valid') { throw 'An already trusted signed driver is required; trust policy will not be changed' }
$kit = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
if (-not (Test-Path -LiteralPath $kit)) { throw 'WDK signtool.exe required for kernel-policy verification' }
& $kit verify /kp /v $driver
if ($LASTEXITCODE -ne 0) { throw 'Kernel signing verification failed' }
if (Get-Process -Name 'PathFlux','PathFlux.Agent','sing-box' -ErrorAction SilentlyContinue) { throw 'Stop PathFlux and sing-box first' }

function Invoke-Lab([string]$Command) {
    & $lab $Command | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "NetworkLab failed: $Command ($LASTEXITCODE)" }
}
function Capture-Network {
    $routes = @(Get-NetRoute | Select-Object DestinationPrefix,NextHop,InterfaceIndex,RouteMetric |
        Sort-Object DestinationPrefix,NextHop,InterfaceIndex,RouteMetric | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress })
    $dns = @(Get-DnsClientServerAddress | Sort-Object InterfaceIndex,AddressFamily |
        ForEach-Object { ConvertTo-Json -InputObject ([ordered]@{ Index=$_.InterfaceIndex; Family=[int]$_.AddressFamily; Servers=@($_.ServerAddresses) }) -Compress })
    $adapters = @(Get-NetAdapter -IncludeHidden | Select-Object InterfaceGuid,InterfaceIndex,Name,Status |
        Sort-Object InterfaceGuid | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress })
    $addresses = @(Get-NetIPAddress | Select-Object InterfaceIndex,IPAddress,PrefixLength |
        Sort-Object InterfaceIndex,IPAddress,PrefixLength | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress })
    return [ordered]@{ Routes=$routes; Dns=$dns; Adapters=$adapters; Addresses=$addresses }
}
function Compare-Network($Before, $After) {
    $issues = @()
    foreach ($key in $Before.Keys) {
        if ((ConvertTo-Json -InputObject $Before[$key] -Compress) -cne (ConvertTo-Json -InputObject $After[$key] -Compress)) {
            $issues += "$key changed"
        }
    }
    return $issues
}
function Invoke-Sc([string[]]$Arguments) {
    & "$env:SystemRoot\System32\sc.exe" @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "SC operation $($Arguments[0]) failed ($LASTEXITCODE)" }
}
$service = 'PathFluxWfpLab_' + [Guid]::NewGuid().ToString('N')
$result = [ordered]@{
    Status='Failed'; DriverSha256=$ExpectedSha256.ToUpperInvariant(); Service=$service
    SignatureVerified=$true; BeforeAbsent=$false; Started=$false; Contract=$false
    DuringNetworkIssues=@(); AfterNetworkIssues=@(); Stopped=$false; Deleted=$false; AfterAbsent=$false
    Error=''; CleanupErrors=@()
    Scope='Registration-only signed driver. No filter attachment, redirection or proxy dataplane tested.'
}
$created = $false
$startAttempted = $false
$before = $null
# Hold a read-only share lock over the checked driver throughout SCM use.
$lock = [IO.File]::Open($driver,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try {
    if ((Get-FileHash -LiteralPath $driver -Algorithm SHA256).Hash -ne $ExpectedSha256) { throw 'Driver changed after signature verification' }
    Invoke-Lab 'wfp-driver-absent'
    $result.BeforeAbsent = $true
    $before = Capture-Network
    if (@(Get-NetAdapter -IncludeHidden | Where-Object Name -eq 'PathFlux-TUN').Count -ne 0) { throw 'PathFlux-TUN adapter present' }
    Invoke-Sc @('create',$service,'type=','kernel','start=','demand','binPath=',('"' + $driver + '"'))
    $created = $true
    $startAttempted = $true
    Invoke-Sc @('start',$service)
    $result.Started = $true
    Invoke-Lab 'wfp-driver-contract'
    $result.Contract = $true
    $result.DuringNetworkIssues = @(Compare-Network $before (Capture-Network))
    if ($result.DuringNetworkIssues.Count -ne 0) { throw 'Network baseline changed while driver was loaded' }
}
catch { $result.Error = $_.Exception.Message }
finally {
    if ($created) {
        if ($startAttempted) {
            try {
                # sc stop may report not active after a failed start. Only delete
                # after independently verifying the owned service is stopped.
                & "$env:SystemRoot\System32\sc.exe" stop $service | Out-Host
                $deadline = [DateTime]::UtcNow.AddSeconds(15)
                do {
                    $state = Get-CimInstance Win32_SystemDriver -Filter "Name='$service'"
                    if ($state -and $state.State -eq 'Stopped') { $result.Stopped=$true; break }
                    Start-Sleep -Milliseconds 250
                } while ([DateTime]::UtcNow -lt $deadline)
                if (-not $result.Stopped) { throw 'Owned driver stop not confirmed; preserve service for VM recovery' }
            } catch { $result.CleanupErrors += $_.Exception.Message }
        }
        if ($result.Stopped -or -not $startAttempted) {
            try { Invoke-Sc @('delete',$service); $result.Deleted=$true }
            catch { $result.CleanupErrors += $_.Exception.Message }
        }
    }
    if ($result.BeforeAbsent) {
        try { Invoke-Lab 'wfp-driver-absent'; $result.AfterAbsent=$true }
        catch { $result.CleanupErrors += $_.Exception.Message }
    }
    if ($before) {
        try { $result.AfterNetworkIssues=@(Compare-Network $before (Capture-Network)) }
        catch { $result.CleanupErrors += $_.Exception.Message }
    }
    $lock.Dispose()
    if ($result.Error -eq '' -and $result.CleanupErrors.Count -eq 0 -and $result.Contract -and
        $result.Stopped -and $result.Deleted -and $result.AfterAbsent -and
        $result.DuringNetworkIssues.Count -eq 0 -and $result.AfterNetworkIssues.Count -eq 0) {
        $result.Status='PassedSignedRegistrationOnly'
    }
    $result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $report -Encoding UTF8
}
if ($result.Status -ne 'PassedSignedRegistrationOnly') { throw "Driver acceptance failed; see $report" }
Write-Host "PassedSignedRegistrationOnly: $report"
