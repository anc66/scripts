#Requires -Version 5.1
#Requires -Modules Microsoft.Graph.Authentication, Microsoft.Graph.Reports

<#
.SYNOPSIS
Reports who created, updated, or deleted Microsoft Entra Conditional Access policies.

.DESCRIPTION
Reads directory audit logs using the active Microsoft Graph session. The report
includes only operations that Graph reports as successful by default. It does
not read sign-in logs or change policies.

Actor and ActorType summarize the identity recorded in InitiatedBy. When both
a user and an application are recorded, Actor identifies the user and the
application fields are preserved. Application includes system actors represented
as apps in Graph. NotRecorded means no user or application name or ID was
provided; the event is kept and no identity is inferred.

The script filters by UTC time range and the Conditional Access service in Graph.
If no policy changes match, it retries by activity name without the service filter.
Use -Verbose to display the tenant, UTC range, and activities returned by Graph.

.PARAMETER LastDays
The number of days to look back from the current UTC time. Accepts 1 through 30
and defaults to 30. The legacy alias Dias is retained for compatibility.
Microsoft Entra ID Free retains audit logs for 7 days; P1 and P2 retain them
for 30 days.

.PARAMETER CsvPath
The path to a comma-delimited UTF-8 .csv file. The parent directory must exist.
Rows are written as they arrive, without a global sort. The script displays the
file path and row count on success and does not emit report objects in this mode.
It never overwrites an existing file or publishes a CSV if the query fails or
finds no matching events. Text that could be interpreted as a spreadsheet
formula is prefixed with an apostrophe in the CSV.

.PARAMETER IncludeNonSuccessful
Includes all recorded outcomes, such as failures, timeouts, and unknown results.
Without this switch, only Result = success is included, even if the actor was
not recorded. A success result does not by itself prove a change to a specific
policy setting.

.INPUTS
None. This script does not accept pipeline input.

.OUTPUTS
System.Management.Automation.PSCustomObject
Without CsvPath, emits one row per target resource, or one row if the event has
no target resources. Rows are sorted by TimestampUtc, most recent first.

.NOTES
Windows PowerShell 5.1 requires .NET Framework 4.7.2 or later for the Microsoft
Graph SDK. Install the Microsoft.Graph.Reports module from Windows PowerShell:
    Install-Module Microsoft.Graph.Reports -Scope CurrentUser
The module installs Microsoft.Graph.Authentication as a dependency.

For delegated access, use AuditLog.Read.All (which requires admin consent) and
sign in with a supported Microsoft Entra role, such as Reports Reader.

.EXAMPLE
PS> Connect-MgGraph -TenantId '<TenantId>' -Scopes 'AuditLog.Read.All' -ContextScope Process
PS> .\Get-EntraConditionalAccessAudit.ps1 -LastDays 7 -Verbose

Connects to a specific tenant and displays policy changes from the last seven days.

.EXAMPLE
PS> .\Get-EntraConditionalAccessAudit.ps1 -LastDays 30 -CsvPath '.\ConditionalAccessAudit.csv'

Exports the available results for the last 30 days to a new CSV file.
#>
[CmdletBinding()]
param(
    [Alias('Dias')]
    [ValidateRange(1, 30)]
    [int]$LastDays = 30,

    [ValidateNotNullOrEmpty()]
    [string]$CsvPath,

    [switch]$IncludeNonSuccessful
)

$graphContext = Get-MgContext
if (-not $graphContext) {
    throw "No active Microsoft Graph session. Run Connect-MgGraph with the AuditLog.Read.All scope."
}

$endTime = [datetime]::UtcNow
$startTime = $endTime.AddDays(-$LastDays)
$invariantCulture = [System.Globalization.CultureInfo]::InvariantCulture
$startUtc = $startTime.ToString('o', $invariantCulture)
$endUtc = $endTime.ToString('o', $invariantCulture)
$dateFilter = "activityDateTime ge $startUtc and activityDateTime le $endUtc"
Write-Verbose "Graph tenant: $($graphContext.TenantId); UTC range: $startUtc to $endUtc"

$actionsByActivity = [ordered]@{
    'Add Conditional Access policy'    = 'Create'
    'Update Conditional Access policy' = 'Update'
    'Delete Conditional Access policy' = 'Delete'
}

function Get-FirstAuditIdentityValue {
    param([string[]]$Values)

    foreach ($value in $Values) {
        if (-not [string]::IsNullOrWhiteSpace($value)) {
            return $value
        }
    }
}

function Test-IncludedAuditResult {
    param($AuditEvent)

    return ($IncludeNonSuccessful.IsPresent -or $AuditEvent.Result -eq 'success')
}

function ConvertTo-AuditRow {
    param($AuditEvent, [string]$Action)

    $user = $AuditEvent.InitiatedBy.User
    $app = $AuditEvent.InitiatedBy.App
    $applicationName = Get-FirstAuditIdentityValue -Values @($app.DisplayName, $app.ServicePrincipalName)
    $actor = Get-FirstAuditIdentityValue -Values @($user.UserPrincipalName, $user.DisplayName, $user.Id)
    $actorType = 'NotRecorded'
    if ($actor) {
        $actorType = 'User'
    }
    else {
        $actor = Get-FirstAuditIdentityValue -Values @($applicationName, $app.ServicePrincipalId, $app.AppId)
        if ($actor) {
            $actorType = 'Application'
        }
    }

    $targetResources = $AuditEvent.TargetResources
    if (-not $targetResources) {
        # Preserve the event even when Graph does not return a target resource.
        $targetResources = @($null)
    }
    $timestampUtc = $AuditEvent.ActivityDateTime.ToUniversalTime().ToString('o', $invariantCulture)

    foreach ($targetResource in $targetResources) {
        [pscustomobject][ordered]@{
            TimestampUtc       = $timestampUtc
            Action             = $Action
            PolicyName         = $targetResource.DisplayName
            PolicyId           = $targetResource.Id
            UserUPN            = $user.UserPrincipalName
            UserDisplayName    = $user.DisplayName
            UserId             = $user.Id
            UserIPAddress      = $user.IpAddress
            ApplicationName    = $applicationName
            ApplicationId      = $app.AppId
            ServicePrincipalId = $app.ServicePrincipalId
            Result             = $AuditEvent.Result
            ResultReason       = $AuditEvent.ResultReason
            CorrelationId      = $AuditEvent.CorrelationId
            EventId            = $AuditEvent.Id
            ActorType          = $actorType
            Actor              = $actor
        }
    }
}

function Get-AuditRow {
    $eventCount = 0
    $matchCount = 0
    $excludedResultCount = 0
    $seenActivities = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $filter = "$dateFilter and loggedByService eq 'Conditional Access'"
    Write-Verbose "Querying audit events for the Conditional Access service."
    Get-MgAuditLogDirectoryAudit -Filter $filter -All -ErrorAction Stop | ForEach-Object {
        $eventCount++
        $activity = ([string]$_.ActivityDisplayName).Trim() -replace '\s+', ' '
        if ($seenActivities.Add($activity)) {
            Write-Verbose "Activity returned by Graph: '$activity'"
        }
        if ($actionsByActivity.Contains($activity)) {
            if (Test-IncludedAuditResult -AuditEvent $_) {
                $matchCount++
                ConvertTo-AuditRow -AuditEvent $_ -Action $actionsByActivity[$activity]
            }
            else {
                $excludedResultCount++
            }
        }
    }
    Write-Verbose "Graph returned $eventCount service events; included $matchCount policy operations and excluded $excludedResultCount based on result."

    if ($matchCount -eq 0) {
        # A matching activity may have a different LoggedByService value.
        foreach ($activity in $actionsByActivity.Keys) {
            Write-Verbose "Querying by activity without the service filter: $activity"
            $filter = "$dateFilter and activityDisplayName eq '$activity'"
            Get-MgAuditLogDirectoryAudit -Filter $filter -All -ErrorAction Stop | ForEach-Object {
                if (Test-IncludedAuditResult -AuditEvent $_) {
                    ConvertTo-AuditRow -AuditEvent $_ -Action $actionsByActivity[$activity]
                }
            }
        }
    }
}

$operationScope = if ($IncludeNonSuccessful) { 'Conditional Access policy operations' } else { 'successful Conditional Access policy operations' }
$noEventsMessage = "Graph returned no $operationScope for tenant $($graphContext.TenantId) between $startUtc and $endUtc (UTC). Check the tenant, time range, and activity in Microsoft Entra audit logs, not sign-in logs."
if (-not $PSBoundParameters.ContainsKey('CsvPath')) {
    $rows = @(Get-AuditRow)
    if ($rows.Count -eq 0) {
        Write-Warning $noEventsMessage
    }
    $rows | Sort-Object -Property TimestampUtc -Descending
    return
}

$provider = $null
$drive = $null
$outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
    $CsvPath, [ref]$provider, [ref]$drive)
if ($provider.Name -ne 'FileSystem' -or [IO.Path]::GetExtension($outputPath) -ne '.csv') {
    throw "CsvPath must be a file system path with a .csv extension."
}
$outputDirectory = [IO.Path]::GetDirectoryName($outputPath)
if (-not [IO.Directory]::Exists($outputDirectory)) {
    throw "The output directory does not exist: $outputDirectory"
}
if (Test-Path -LiteralPath $outputPath) {
    throw "The output path already exists: $outputPath"
}

$tempPath = Join-Path -Path $outputDirectory -ChildPath ('.entra-audit-' + [guid]::NewGuid().ToString('N') + '.tmp')
$rowCount = 0
$formulaPrefix = [regex]'^[\s\p{C}]*[=+\-@\uFF1D\uFF0B\uFF0D\uFF20]|^[\t\r\n]'
try {
    Get-AuditRow | ForEach-Object {
        $rowCount++
        foreach ($column in $_.PSObject.Properties) {
            $value = $column.Value
            if ($value -is [string] -and $formulaPrefix.IsMatch($value)) {
                $column.Value = "'" + $value
            }
        }
        $_
    } | Export-Csv -LiteralPath $tempPath -Delimiter ',' -Encoding UTF8 -NoTypeInformation -NoClobber -ErrorAction Stop

    if ($rowCount -gt 0) {
        # Publish only after a successful export. File.Move does not overwrite.
        [IO.File]::Move($tempPath, $outputPath)
        Write-Host "CSV exported ($rowCount rows): $outputPath"
    }
}
finally {
    if (Test-Path -LiteralPath $tempPath -PathType Leaf) {
        Remove-Item -LiteralPath $tempPath -ErrorAction Continue
    }
}

if ($rowCount -eq 0) {
    Write-Warning $noEventsMessage
}
