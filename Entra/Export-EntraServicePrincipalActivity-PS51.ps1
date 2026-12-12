#Requires -Version 5.1
#Requires -PSEdition Desktop

<#
.SYNOPSIS
    Exports service principal activity and credential metadata from Microsoft Entra ID.
.DESCRIPTION
    Read-only. Exports one CSV row per Application or Legacy service principal
    in a Workforce tenant (global cloud). Managed identities and other identity
    types are excluded. Directory inventory comes from Microsoft Graph v1.0.
    The activity report comes from Graph beta (preview, subject to change).
    Lookups are paginated and joined by appId within the requested tenant.

    LastReportedActivityDateTime is the latest reported timestamp across the
    overall, app-only client/resource, and delegated client/resource categories.
    LastReportedActivityOrigin names the source and LastReportedActivityRequestId
    identifies the reported request when available. Ties prefer the overall
    summary, then app-only client/resource, then delegated client/resource.
    Preview activity can include partial attempts, and classification as app-only
    can be inaccurate. It does not prove a successful sign-in or token issuance.
    NoReportRecord and NoTimestamp do not prove inactivity.

    ServicePrincipal and AppRegistration credential columns are kept separate.
    AppRegistration columns cover only a matching local app registration.
    Columns ending in SecretLatestValidFromUtc or CertificateLatestValidFromUtc
    contain the newest validity start among credentials still listed, including future dates.
    They do not prove creation, rotation, or deletion dates; use directory audit
    logs for that. Next*ExpiryUtc is the earliest expiration after export start.
    Certificate columns include X.509 keys, which can include SAML or encryption
    certificates, not just credentials used to authenticate the app.
    Federated credentials are not included. Blank counts mean data was unavailable
    or not applicable; zero means no matching entries were returned.
    The CSV does not include secret values, hints, or certificate material.
    Application.Read.All queries that select keyCredentials are subject to
    Graph throttling; the SDK handles transient throttling retries.
.PARAMETER TenantId
    Directory (tenant) ID of the Entra Workforce tenant.
.PARAMETER OutputPath
    Path to a new CSV in an existing, access-controlled directory.
    The script does not overwrite existing files.
.PARAMETER InventoryOnly
    Skips the beta sign-in activity report. Can be combined with IncludeRisk.
.PARAMETER IncludeRisk
    Adds riskLookupStatus, riskLevel, riskState, riskDetail, riskLastUpdatedDateTime
    (UTC), and riskIsProcessing from Microsoft Entra ID Protection (Graph v1.0).
    Records are matched by service principal object ID, not application ID.
    NoReportRecord means no matching record was returned, not that risk is absent.
    Requires Workload ID Premium, the IdentityRiskyServicePrincipal.Read.All
    delegated permission, and a supported role such as Security Reader.
.PARAMETER UseDeviceCode
    Uses device-code authentication, only where tenant policy allows it.
.NOTES
    Requires .NET Framework 4.7.2 or later and Microsoft.Graph.Authentication
    2.0 or later installed for Windows PowerShell. Use Application.Read.All
    delegated permission; activity also requires AuditLog.Read.All, Entra ID
    P1/P2 and a supported role such as Reports Reader. Admin consent is required.
    UTF-8 CSV with BOM. Provided without support or warranty.
.LINK
    https://learn.microsoft.com/en-us/graph/api/resources/serviceprincipalsigninactivity?view=graph-rest-beta
.LINK
    https://learn.microsoft.com/en-us/graph/api/identityprotectionroot-list-riskyserviceprincipals?view=graph-rest-1.0
.EXAMPLE
    .\Export-EntraServicePrincipalActivity-PS51.ps1 -TenantId '00000000-0000-0000-0000-000000000001' -OutputPath "$env:LOCALAPPDATA\EntraServicePrincipalActivity.csv"
.EXAMPLE
    .\Export-EntraServicePrincipalActivity-PS51.ps1 -TenantId '00000000-0000-0000-0000-000000000001' -OutputPath "$env:LOCALAPPDATA\EntraServicePrincipalRisk.csv" -InventoryOnly -IncludeRisk
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [guid]$TenantId,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath,

    [switch]$InventoryOnly,

    [switch]$UseDeviceCode,

    [switch]$IncludeRisk
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$activityFields = [ordered]@{
    ReportedSummary       = 'lastSignInActivity'
    AppOnlyClient         = 'applicationAuthenticationClientSignInActivity'
    AppOnlyResource       = 'applicationAuthenticationResourceSignInActivity'
    DelegatedClient       = 'delegatedClientSignInActivity'
    DelegatedResource     = 'delegatedResourceSignInActivity'
}

function Get-GraphItems {
    param([string]$Endpoint, [string]$Query)

    $next = "https://graph.microsoft.com$Endpoint"
    if ($Query) { $next += "?$Query" }
    $visited = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    while ($next) {
        $uri = [uri]$next
        if (-not $uri.IsAbsoluteUri -or $uri.Scheme -ne 'https' -or
            $uri.Host -ne 'graph.microsoft.com' -or -not $uri.IsDefaultPort -or
            $uri.UserInfo -or $uri.Fragment -or $uri.AbsolutePath -cne $Endpoint -or
            -not $visited.Add($next)) {
            throw "Unexpected or repeated Microsoft Graph page URI for $Endpoint."
        }
        $json = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType Json -ErrorAction Stop
        $page = $jsonParser.DeserializeObject($json)
        if ($page -isnot [System.Collections.IDictionary] -or $page['value'] -isnot [array]) {
            throw "Unexpected Microsoft Graph response for $Endpoint."
        }
        foreach ($item in $page['value']) { $item }
        $next = $page['@odata.nextLink']
    }
}

function Convert-GraphDate {
    param([string]$Text, [string]$Field)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $date = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse(
        $Text, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$date
    )) {
        throw "Microsoft Graph returned an invalid timestamp for $Field."
    }
    if ($date -eq [DateTimeOffset]::MinValue) { return $null }
    return $date
}

function Format-UtcDate {
    param([AllowNull()][object]$Date)
    if ($null -ne $Date) { return $Date.UtcDateTime.ToString('o') }
}

function Protect-CsvText {
    param([AllowNull()][string]$Text)
    if ($Text -match '^(?:[\t\r\n]|\s*[=+@-])') { return "'$Text" }
    return $Text
}

function Get-CredentialSummary {
    param([AllowNull()][object[]]$Credentials, [switch]$CertificatesOnly)

    $count = $null
    $latestStart = $null
    $nextExpiry = $null
    if ($null -ne $Credentials) {
        $count = 0
        foreach ($credential in $Credentials) {
            if ($CertificatesOnly -and $credential['type'] -notin @('AsymmetricX509Cert', 'X509CertAndPassword')) { continue }
            $count++
            $start = Convert-GraphDate $credential['startDateTime'] 'credential.startDateTime'
            $end = Convert-GraphDate $credential['endDateTime'] 'credential.endDateTime'
            if ($null -ne $start -and ($null -eq $latestStart -or $start -gt $latestStart)) { $latestStart = $start }
            if ($null -ne $end -and $end -gt $asOf -and ($null -eq $nextExpiry -or $end -lt $nextExpiry)) {
                $nextExpiry = $end
            }
        }
    }
    [pscustomobject]@{
        Count       = $count
        ValidFrom   = Format-UtcDate $latestStart
        NextExpiry  = Format-UtcDate $nextExpiry
    }
}

function New-ServicePrincipalRow {
    param([System.Collections.IDictionary]$Principal)

    $appId = $Principal['appId']
    $type = $Principal['servicePrincipalType']
    $ownerTenant = $Principal['appOwnerOrganizationId']
    $registration = $null
    $registrationStatus = 'NotApplicable'
    if ($type -eq 'Application') {
        if ($ownerTenant -and $ownerTenant -ne $TenantId.ToString()) {
            $registrationStatus = 'ExternalOwner'
        }
        elseif ($appId -and $apps.TryGetValue($appId, [ref]$registration)) {
            $registrationStatus = 'LocalRegistrationFound'
        }
        else {
            $registrationStatus = 'NotFoundInTenant'
        }
    }
    $spSecrets = Get-CredentialSummary -Credentials $Principal['passwordCredentials']
    $spCerts = Get-CredentialSummary -Credentials $Principal['keyCredentials'] -CertificatesOnly

    $activity = $null
    $activityStatus = 'NotRequested'
    if (-not $InventoryOnly) {
        if ($appId -and $activityByApp.TryGetValue($appId, [ref]$activity)) {
            $activityStatus = 'NoTimestamp'
        }
        else {
            $activityStatus = 'NoReportRecord'
        }
    }
    if ($null -eq $activity) { $activity = @{} }

    $row = [ordered]@{
        tenantId                       = $TenantId
        servicePrincipalId             = $Principal['id']
        appId                          = $appId
        displayName                    = Protect-CsvText $Principal['displayName']
        servicePrincipalType           = $type
        accountEnabled                 = $Principal['accountEnabled']
        appOwnerOrganizationId         = $ownerTenant
        appRegistrationStatus          = $registrationStatus
        appRegistrationId              = $null
        appRegistrationCreatedDateTime = $null
        activityLookupStatus           = $activityStatus
        LastReportedActivityDateTime   = $null
        LastReportedActivityOrigin     = $null
        LastReportedActivityRequestId  = $null
    }
    $latest = $null
    foreach ($category in $activityFields.Keys) {
        $event = $activity[$category]
        $date = $null
        $requestId = $null
        if ($null -ne $event) {
            $date = $event.Date
            $requestId = Protect-CsvText $event.RequestId
            if ($null -eq $latest -or $date -gt $latest) {
                $latest = $date
                $row.activityLookupStatus = 'Reported'
                $row.LastReportedActivityDateTime = Format-UtcDate $date
                $row.LastReportedActivityOrigin = $activityFields[$category] + '.lastSignInDateTime'
                $row.LastReportedActivityRequestId = $requestId
            }
        }
        $row["${category}LastSignInDateTime"] = Format-UtcDate $date
        $row["${category}LastSignInRequestId"] = $requestId
    }
    if ($null -ne $registration) {
        $row.appRegistrationId = $registration.Id
        $row.appRegistrationCreatedDateTime = $registration.CreatedDateTime
    }
    $appSecrets = $null
    $appCerts = $null
    if ($null -ne $registration) {
        $appSecrets = $registration.Secrets
        $appCerts = $registration.Certificates
    }
    $credentialGroups = [ordered]@{
        ServicePrincipalSecret      = $spSecrets
        ServicePrincipalCertificate = $spCerts
        AppRegistrationSecret       = $appSecrets
        AppRegistrationCertificate  = $appCerts
    }
    foreach ($group in $credentialGroups.Keys) {
        $summary = $credentialGroups[$group]
        $row["${group}Count"] = if ($null -ne $summary) { $summary.Count }
        $row["${group}LatestValidFromUtc"] = if ($null -ne $summary) { $summary.ValidFrom }
        $row["${group}NextExpiryUtc"] = if ($null -ne $summary) { $summary.NextExpiry }
    }
    if ($IncludeRisk) {
        $risk = $null
        $riskStatus = 'NoReportRecord'
        if ($Principal['id'] -and $riskById.TryGetValue($Principal['id'], [ref]$risk)) {
            $riskStatus = 'Reported'
        }
        else {
            $risk = @{}
        }
        $row.riskLookupStatus = $riskStatus
        $row.riskLevel = Protect-CsvText $risk['riskLevel']
        $row.riskState = Protect-CsvText $risk['riskState']
        $row.riskDetail = Protect-CsvText $risk['riskDetail']
        $row.riskLastUpdatedDateTime = Format-UtcDate (Convert-GraphDate $risk['riskLastUpdatedDateTime'] 'riskLastUpdatedDateTime')
        $row.riskIsProcessing = $risk['isProcessing']
    }
    return [pscustomobject]$row
}

if ($TenantId -eq [guid]::Empty) { throw 'Specify a non-empty tenant ID.' }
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

Import-Module Microsoft.Graph.Authentication -MinimumVersion 2.0 -ErrorAction Stop
$scopes = @('Application.Read.All')
if (-not $InventoryOnly) { $scopes += 'AuditLog.Read.All' }
if ($IncludeRisk) { $scopes += 'IdentityRiskyServicePrincipal.Read.All' }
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
$asOf = [DateTimeOffset]::UtcNow
$riskById = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
if ($IncludeRisk) {
    Write-Verbose 'Reading service principal risk from Microsoft Entra ID Protection.'
    $riskQuery = '$select=id,riskLevel,riskState,riskDetail,riskLastUpdatedDateTime,isProcessing'
    Get-GraphItems '/v1.0/identityProtection/riskyServicePrincipals' $riskQuery |
        ForEach-Object {
            if (-not $_['id']) { throw 'Microsoft Graph returned a risk record without a service principal object ID.' }
            $riskById[$_['id']] = $_
        }
}

$activityByApp = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
if (-not $InventoryOnly) {
    Write-Verbose 'Reading service principal sign-in activity (Graph beta).'
    Get-GraphItems '/beta/reports/servicePrincipalSignInActivities' |
        ForEach-Object {
            $appId = $_['appId']
            if ($appId) {
                $stored = $null
                if (-not $activityByApp.TryGetValue($appId, [ref]$stored)) {
                    $stored = @{}
                    $activityByApp[$appId] = $stored
                }
                foreach ($category in $activityFields.Keys) {
                    $origin = $activityFields[$category]
                    $event = $_[$origin]
                    if ($null -eq $event) { continue }
                    $date = Convert-GraphDate $event['lastSignInDateTime'] "$origin.lastSignInDateTime"
                    if ($null -eq $date) { continue }
                    $existing = $stored[$category]
                    if ($null -eq $existing -or $date -gt $existing.Date -or
                        ($date -eq $existing.Date -and -not $existing.RequestId -and $event['lastSignInRequestId'])) {
                        $stored[$category] = [pscustomobject]@{ Date = $date; RequestId = $event['lastSignInRequestId'] }
                    }
                }
            }
        }
}

Write-Verbose 'Reading local app registrations and summarizing credential metadata.'
$apps = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
Get-GraphItems '/v1.0/applications' '$top=500&$select=id,appId,createdDateTime,passwordCredentials,keyCredentials' |
    ForEach-Object {
        $appId = $_['appId']
        if ($appId -and $_['@odata.type'] -ne '#microsoft.graph.agentIdentityBlueprint') {
            $apps[$appId] = [pscustomobject]@{
                Id              = $_['id']
                CreatedDateTime = $_['createdDateTime']
                Secrets         = Get-CredentialSummary -Credentials $_['passwordCredentials']
                Certificates    = Get-CredentialSummary -Credentials $_['keyCredentials'] -CertificatesOnly
            }
        }
    }

$partialPath = Join-Path $directory ('.entra-service-principal-{0}.partial' -f [guid]::NewGuid())
$seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$stats = @{ Exported = 0; WithActivity = 0; SkippedTypes = 0 }
try {
    Write-Verbose 'Reading and exporting service principals.'
    Get-GraphItems '/v1.0/servicePrincipals' '$top=100&$select=id,appId,displayName,accountEnabled,servicePrincipalType,appOwnerOrganizationId,passwordCredentials,keyCredentials' |
        ForEach-Object {
            if ($_['servicePrincipalType'] -notin @('Application', 'Legacy')) {
                $stats.SkippedTypes++
            }
            elseif (-not $_['id']) {
                throw 'Microsoft Graph returned a service principal without an object ID.'
            }
            elseif ($seen.Add($_['id'])) {
                $row = New-ServicePrincipalRow -Principal $_
                $stats.Exported++
                if ($row.activityLookupStatus -eq 'Reported') { $stats.WithActivity++ }
                $row
            }
        } | Export-Csv -LiteralPath $partialPath -NoClobber -NoTypeInformation -Encoding UTF8

    if ($stats.Exported -eq 0) {
        $header = New-ServicePrincipalRow -Principal @{} | ConvertTo-Csv -NoTypeInformation | Select-Object -First 1
        Set-Content -LiteralPath $partialPath -Value $header -Encoding UTF8
    }
    elseif (-not $InventoryOnly -and $stats.WithActivity -eq 0) {
        Write-Warning 'No activity timestamps were matched. Do not treat this report as evidence of inactivity.'
    }
    [IO.File]::Move($partialPath, $csvPath)
}
finally {
    if (Test-Path -LiteralPath $partialPath) { Remove-Item -LiteralPath $partialPath -ErrorAction Continue }
}

[pscustomobject]@{
    TenantId                = $TenantId
    OutputPath              = $csvPath
    ServicePrincipals       = $stats.Exported
    WithReportedActivity    = $stats.WithActivity
    SkippedOtherTypes       = $stats.SkippedTypes
    InventoryOnly           = $InventoryOnly.IsPresent
    Elapsed                 = $started.Elapsed
}
