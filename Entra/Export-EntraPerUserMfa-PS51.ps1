#Requires -Version 5.1
#Requires -PSEdition Desktop

<#
.SYNOPSIS
    Exports the legacy per-user MFA state for users in a Microsoft Entra Workforce tenant.
.DESCRIPTION
    Lists user object IDs directly from Microsoft Graph v1.0, then reads per-user
    authentication requirements through Graph beta in batches of up to 20.
    Does not require another script or an input CSV. All batched operations are
    GET requests; the script does not change user settings.

    perUserMfaState contains disabled, enabled, or enforced when Graph returns
    a known state. Missing states and lookup errors are not treated as disabled:
    see lookupStatus, httpStatus, and errorCode. Unknown states are retained and
    marked UnknownState. HTTP 401 or 403 responses stop the export.
    This report does not evaluate Conditional Access, Security Defaults, or MFA
    requirements for a specific sign-in. Graph beta is subject to change.
.PARAMETER TenantId
    Directory (tenant) ID of the Entra Workforce tenant in the global cloud.
.PARAMETER OutputPath
    New CSV path in an existing access-controlled directory. The report uses
    UTF-8 with BOM and is not published if the export stops early.
.PARAMETER MaxUsers
    Limit the export to the first N unique users returned by Graph (not a random
    sample). The default, zero, exports all users.
.PARAMETER UseDeviceCode
    Uses device-code authentication, only if allowed by the tenant.
.NOTES
    Requires .NET Framework 4.7.2 or later and Microsoft.Graph.Authentication 2.0
    or later installed for Windows PowerShell 5.1. Sign in with a work or school
    member account with an Entra role such as Global Reader and the delegated
    scopes User.ReadBasic.All and Policy.Read.All, with admin consent.

    Individual requests inside a batch are still subject to throttling. Transient
    subrequest failures are retried up to four times, honoring Retry-After.
    Protect the report: it contains user identifiers and security settings.
    Provided without support or warranty.
.EXAMPLE
    .\Export-EntraPerUserMfa-PS51.ps1 -TenantId '00000000-0000-0000-0000-000000000001' -OutputPath "$env:LOCALAPPDATA\EntraPerUserMfa.csv" -MaxUsers 1000
.LINK
    https://learn.microsoft.com/en-us/graph/api/authentication-get?view=graph-rest-beta
.LINK
    https://learn.microsoft.com/en-us/graph/json-batching
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateScript({ $_ -ne [guid]::Empty })]
    [guid]$TenantId,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath,

    [ValidateRange(0, 2147483647)]
    [int]$MaxUsers = 0,

    [switch]$UseDeviceCode
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-EntraUsersForMfa {
    $next = 'https://graph.microsoft.com/v1.0/users?$top=999&$select=id,userPrincipalName,displayName'
    $visited = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $seen = [System.Collections.Generic.HashSet[guid]]::new()
    while ($next) {
        $uri = [uri]$next
        if (-not $uri.IsAbsoluteUri -or $uri.Scheme -ne 'https' -or
            $uri.Host -ne 'graph.microsoft.com' -or -not $uri.IsDefaultPort -or
            $uri.UserInfo -or $uri.Fragment -or $uri.AbsolutePath -cne '/v1.0/users' -or
            -not $visited.Add($next)) {
            throw 'Unexpected or repeated Microsoft Graph users page URI.'
        }
        $json = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType Json
        $page = $jsonParser.DeserializeObject($json)
        if ($page -isnot [System.Collections.IDictionary] -or $page['value'] -isnot [array]) {
            throw 'Unexpected Microsoft Graph users response.'
        }
        foreach ($user in $page['value']) {
            $id = [guid]::Empty
            if ($user -isnot [System.Collections.IDictionary] -or
                -not [guid]::TryParse([string]$user['id'], [ref]$id) -or $id -eq [guid]::Empty) {
                throw 'Microsoft Graph returned a user without a valid object ID.'
            }
            if ($seen.Add($id)) {
                [pscustomobject]@{ Id = $id.ToString(); UserPrincipalName = $user['userPrincipalName']; DisplayName = $user['displayName'] }
                if ($MaxUsers -gt 0 -and $seen.Count -ge $MaxUsers) { return }
            }
        }
        $next = $page['@odata.nextLink']
    }
}

function Get-MfaRetryDelay {
    param([object]$Headers, [int]$Attempt)

    if ($Headers -is [System.Collections.IDictionary]) {
        foreach ($name in $Headers.Keys) {
            if ($name -ine 'Retry-After') { continue }
            $values = @($Headers[$name])
            if ($values.Count -eq 0) { continue }
            $text = [string]$values[0]
            $seconds = 0
            if ([int]::TryParse($text, [ref]$seconds) -and $seconds -ge 0) { return $seconds }
            $date = [DateTimeOffset]::MinValue
            if ([DateTimeOffset]::TryParse($text, [Globalization.CultureInfo]::InvariantCulture,
                    [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$date)) {
                return [Math]::Max(0, [Math]::Ceiling(($date - [DateTimeOffset]::UtcNow).TotalSeconds))
            }
        }
    }
    return [Math]::Pow(2, $Attempt)
}

function Protect-MfaCsvText {
    param([AllowNull()][string]$Text)
    if ($Text -match '^(?:[\t\r\n]|\s*[=+@-])') { return "'$Text" }
    return $Text
}

function New-MfaRow {
    param($User, $State, $LookupStatus, $HttpStatus, $ErrorCode)

    [pscustomobject][ordered]@{
        tenantId          = $TenantId.ToString()
        id                = $User.Id
        userPrincipalName = Protect-MfaCsvText $User.UserPrincipalName
        displayName       = Protect-MfaCsvText $User.DisplayName
        perUserMfaState    = Protect-MfaCsvText $State
        lookupStatus      = $LookupStatus
        httpStatus        = $HttpStatus
        errorCode         = Protect-MfaCsvText $ErrorCode
    }
}

function Get-MfaBatchRows {
    param([object[]]$Users)

    $results = @{}
    $pending = @($Users)
    for ($attempt = 0; $pending.Count -gt 0; $attempt++) {
        $requests = @(
            foreach ($user in $pending) {
                @{ id = $user.Id; method = 'GET'; url = "/users/$($user.Id)/authentication/requirements" }
            }
        )
        $body = @{ requests = $requests } | ConvertTo-Json -Depth 4 -Compress
        $stats.Batches++
        $json = Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/beta/$batch' `
            -Body $body -ContentType 'application/json' -OutputType Json
        $batch = $jsonParser.DeserializeObject($json)
        if ($batch -isnot [System.Collections.IDictionary] -or $batch['responses'] -isnot [array] -or
            $batch['responses'].Count -ne $requests.Count) {
            throw 'Microsoft Graph returned an incomplete batch response.'
        }
        $responses = @{}
        foreach ($response in $batch['responses']) {
            if ($response -isnot [System.Collections.IDictionary] -or
                $response['id'] -isnot [string] -or [string]::IsNullOrWhiteSpace($response['id']) -or
                $responses.ContainsKey($response['id']) -or $response['status'] -isnot [int]) {
                throw 'Microsoft Graph returned an invalid or duplicate batch response.'
            }
            $responses[$response['id']] = $response
        }

        $retryDelay = 0
        $retry = @(
            foreach ($user in $pending) {
                $response = $responses[$user.Id]
                if ($null -eq $response) { throw 'Microsoft Graph batch response did not match a user request.' }
                $status = $response['status']
                if ($status -in @(401, 403)) {
                    throw "Per-user MFA lookup returned HTTP $status. Check the delegated Policy.Read.All scope, the active Entra role and tenant policy."
                }
                if ($status -eq 429) { $stats.Throttled++ }
                if ($status -in @(408, 429, 500, 502, 503, 504) -and $attempt -lt 4) {
                    $retryDelay = [Math]::Max($retryDelay, (Get-MfaRetryDelay -Headers $response['headers'] -Attempt $attempt))
                    $user
                    continue
                }

                $state = $null
                $errorCode = $null
                $responseBody = $response['body']
                if ($status -eq 200) {
                    $state = if ($responseBody -is [System.Collections.IDictionary] -and $responseBody['perUserMfaState'] -is [string]) {
                        $responseBody['perUserMfaState']
                    }
                    if ([string]::IsNullOrWhiteSpace($state)) {
                        $state = $null
                        $label = 'MissingState'
                    }
                    elseif ($state -in @('disabled', 'enabled', 'enforced')) {
                        $state = $state.ToLowerInvariant()
                        $label = 'Reported'
                        $stats[$state]++
                    }
                    else {
                        $label = 'UnknownState'
                    }
                }
                else {
                    $label = if ($status -eq 404) { 'NotFound' } else { 'RequestFailed' }
                    if ($responseBody -is [System.Collections.IDictionary] -and $responseBody['error'] -is [System.Collections.IDictionary]) {
                        $errorCode = $responseBody['error']['code']
                    }
                }
                if ($label -ne 'Reported') { $stats.Unclassified++ }
                $results[$user.Id] = New-MfaRow -User $user -State $state -LookupStatus $label -HttpStatus $status -ErrorCode $errorCode
            }
        )
        $pending = $retry
        if ($pending.Count -gt 0) {
            Write-Verbose "Retrying $($pending.Count) MFA lookups after $retryDelay seconds."
            Start-Sleep -Seconds $retryDelay
        }
    }
    foreach ($user in $Users) { $results[$user.Id] }
}

$provider = $null
$drive = $null
$csvPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath, [ref]$provider, [ref]$drive)
if ($provider.Name -ne 'FileSystem' -or [IO.Path]::GetExtension($csvPath) -ne '.csv') {
    throw 'OutputPath must be a filesystem path with a .csv extension.'
}
$directory = [IO.Path]::GetDirectoryName($csvPath)
if (-not [IO.Directory]::Exists($directory)) { throw "Output directory not found: $directory" }
if (Test-Path -LiteralPath $csvPath) { throw "Output file already exists: $csvPath" }

Add-Type -AssemblyName System.Web.Extensions
$jsonParser = [System.Web.Script.Serialization.JavaScriptSerializer]::new()
$jsonParser.MaxJsonLength = 16MB

Import-Module Microsoft.Graph.Authentication -MinimumVersion 2.0
$scopes = @('User.ReadBasic.All', 'Policy.Read.All')
$connection = @{
    TenantId = $TenantId.ToString(); Scopes = $scopes; ContextScope = 'Process'
    Environment = 'Global'; NoWelcome = $true
}
if ($UseDeviceCode) { $connection.UseDeviceCode = $true }
Connect-MgGraph @connection
$context = Get-MgContext
if (-not $context -or $context.TenantId -ne $TenantId.ToString() -or $context.AuthType -ne 'Delegated') {
    throw 'No delegated Microsoft Graph connection for the requested tenant.'
}
foreach ($scope in $scopes) {
    if ($scope -notin $context.Scopes) { throw "Missing delegated scope: $scope." }
}

$started = [Diagnostics.Stopwatch]::StartNew()
$stats = @{ Batches = 0; Throttled = 0; disabled = 0; enabled = 0; enforced = 0; Unclassified = 0 }
$partialPath = Join-Path $directory ('.entra-per-user-mfa-{0}.partial' -f [guid]::NewGuid())
try {
    Write-Progress -Activity 'Exporting per-user MFA' -Status 'Listing users'
    $users = @(Get-EntraUsersForMfa)
    if ($users.Count -eq 0) {
        $header = New-MfaRow -User ([pscustomobject]@{ Id = $null; UserPrincipalName = $null; DisplayName = $null }) |
            ConvertTo-Csv -NoTypeInformation | Select-Object -First 1
        Set-Content -LiteralPath $partialPath -Value $header -Encoding UTF8
    }
    else {
        $batchSize = 20
        & {
            for ($offset = 0; $offset -lt $users.Count; $offset += $batchSize) {
                $end = [Math]::Min($users.Count, $offset + $batchSize)
                if ($offset % 200 -eq 0) {
                    Write-Progress -Activity 'Exporting per-user MFA' -Status "$offset / $($users.Count) users processed" `
                        -PercentComplete ([int][Math]::Floor(100.0 * $offset / $users.Count))
                }
                Get-MfaBatchRows -Users $users[$offset..($end - 1)]
            }
        } | Export-Csv -LiteralPath $partialPath -NoClobber -NoTypeInformation -Encoding UTF8
    }
    [IO.File]::Move($partialPath, $csvPath)
}
finally {
    Write-Progress -Activity 'Exporting per-user MFA' -Completed
    if (Test-Path -LiteralPath $partialPath) { Remove-Item -LiteralPath $partialPath -ErrorAction Continue }
}
if ($stats.Unclassified -gt 0) {
    Write-Warning "$($stats.Unclassified) users did not return a recognized MFA state. See lookupStatus in the CSV."
}
[pscustomobject]@{
    TenantId           = $TenantId
    OutputPath         = $csvPath
    Users              = $users.Count
    Disabled           = $stats.disabled
    Enabled            = $stats.enabled
    Enforced           = $stats.enforced
    Unclassified       = $stats.Unclassified
    BatchRequests      = $stats.Batches
    ThrottledResponses = $stats.Throttled
    Elapsed            = $started.Elapsed
}
