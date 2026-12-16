#Requires -Version 5.1
#Requires -Modules Az.Accounts

<#
.SYNOPSIS
    Anexa los eventos de una politica de acceso condicional a un CSV por horas UTC.
.DESCRIPTION
    Usa Get-RO-CAP-Req-Events_ShortV2.kql sin modificar el archivo. Conserva sus
    12 columnas. Al cerrar cada dia UTC y al llegar al corte de la ejecucion,
    elimina filas identicas dentro de ese dia, conservando la primera aparicion.
    No compara filas entre dias ni reprocesa el historial de un checkpoint antiguo.
    Reanuda desde <OutputPath>.state.json. Mantenga ambos archivos juntos, sin
    editarlos, en una carpeta local autorizada. Importe las columnas como texto
    si abre el CSV en Excel: los valores se exportan tal como vienen de los logs.
.PARAMETER WorkspaceId
    GUID (Workspace ID) del area de trabajo de Log Analytics, no el Tenant ID.
.PARAMETER StartUtc
    Inicio inclusivo ISO 8601 con Z o desfase explicito. Repitalo al reanudar.
.PARAMETER LastDays
    Dias de 24 horas anteriores al corte UTC, por ejemplo -LastDays 14.
    No se combina con StartUtc ni EndUtc. Al repetir el comando con el mismo
    CSV, continua desde el checkpoint sin eliminar filas anteriores.
.PARAMETER EndUtc
    Fin exclusivo ISO 8601. Si se omite, usa la ultima hora UTC cerrada con
    un margen de una hora para ingestion. El margen no garantiza que hayan llegado todos los logs.
.PARAMETER OutputPath
    Ruta del CSV UTF-8. Use una ruta nueva para otra consulta, workspace o rango inicial.
.PARAMETER KeepDuplicates
    Omite la limpieza diaria para conservar cada evento exportado. No recupera
    filas ya eliminadas; use un CSV nuevo para volver a exportarlas.
.NOTES
    Compatible con Windows PowerShell 5.1 y PowerShell 7.5 o superior.
    Autentiquese antes con Connect-AzAccount usando Az.Accounts. Su cuenta
    necesita permiso de consulta sobre SigninLogs en el workspace (Azure publico).
#>
[CmdletBinding(DefaultParameterSetName = 'FixedRange')]
param(
    [Parameter(Mandatory)] [guid]$WorkspaceId,
    [Parameter(Mandatory, ParameterSetName = 'FixedRange')]
    [string]$StartUtc,
    [Parameter(Mandatory, ParameterSetName = 'RelativeRange')]
    [ValidateRange(1, 3650)]
    [int]$LastDays,
    [Parameter(ParameterSetName = 'FixedRange')]
    [string]$EndUtc,
    [Parameter(Mandatory)] [string]$OutputPath,
    [switch]$KeepDuplicates
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$culture = [Globalization.CultureInfo]::InvariantCulture
$utf8 = [Text.UTF8Encoding]::new($true)
$isDesktop = $PSVersionTable.PSEdition -eq 'Desktop'
Add-Type -AssemblyName System.Net.Http
if ($isDesktop) {
    Add-Type -AssemblyName System.Web.Extensions
    $jsonParser = [Web.Script.Serialization.JavaScriptSerializer]::new()
    $jsonParser.MaxJsonLength = [int]::MaxValue
} elseif ($PSVersionTable.PSVersion -lt [version]'7.5') {
    throw 'Use Windows PowerShell 5.1 o PowerShell 7.5 o superior.'
}
$columns = @(
    'UserPrincipalName', 'AppDisplayName', 'IPAddress', 'Location',
    'DevBrowser', 'DeviceId', 'DevIsCompliant', 'DevIsManaged', 'DevOS',
    'City', 'CountryOrRegion', 'State'
)

function ConvertTo-UtcDate([string]$Value, [string]$Name) {
    if ($Value -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,7})?)?(Z|[+-]\d{2}:\d{2})$') {
        throw "$Name debe estar en ISO 8601 con Z o desfase explicito."
    }
    return [DateTimeOffset]::Parse($Value, $culture).ToUniversalTime()
}

function Get-UtcHour([DateTimeOffset]$Value) {
    return $Value.AddTicks(-($Value.Ticks % [TimeSpan]::TicksPerHour))
}

function Format-Utc([DateTimeOffset]$Value) {
    return $Value.UtcDateTime.ToString('o', $culture)
}

function Read-ExportJson([string]$Json) {
    if ($isDesktop) { return $jsonParser.DeserializeObject($Json) }
    return ConvertFrom-Json -InputObject $Json -AsHashtable -DateKind String
}

function Publish-StagedFile([string]$Source, [string]$Destination) {
    if (-not [IO.File]::Exists($Destination)) {
        [IO.File]::Move($Source, $Destination)
    } elseif (-not $isDesktop) {
        [IO.File]::Move($Source, $Destination, $true)
    } else {
        for ($attempt = 0; ; $attempt++) {
            try {
                [IO.File]::Replace($Source, $Destination, [NullString]::Value)
                break
            } catch [IO.IOException] {
                # Windows can briefly lock either file during replacement.
                $win32Code = $_.Exception.GetBaseException().HResult -band 0xffff
                if ($attempt -ge 5 -or $win32Code -notin 32, 33, 1175 -or
                    -not [IO.File]::Exists($Source) -or -not [IO.File]::Exists($Destination)) {
                    throw
                }
                Start-Sleep -Milliseconds (100 * ($attempt + 1))
            }
        }
    }
}

function Save-Checkpoint {
    $tempPath = "$statePath.tmp"
    try {
        $json = $state | ConvertTo-Json -Compress
        $bytes = $utf8.GetBytes($json)
        $file = [IO.File]::Open($tempPath, 'Create', 'Write', 'None')
        try {
            $file.Write($bytes, 0, $bytes.Length)
            $file.Flush($true)
        } finally {
            $file.Dispose()
        }
        Publish-StagedFile $tempPath $statePath
    } finally {
        [IO.File]::Delete($tempPath)
    }
}

function New-DeduplicatedDay([long]$StartByte) {
    # Import-Csv needs a header even when reading only the tail of the main CSV.
    $raw = [IO.File]::Open($dailyRawPath, 'CreateNew', 'Write', 'None')
    try {
        if ($StartByte -gt 0) {
            $header = $utf8.GetBytes(($columns -join ',') + [Environment]::NewLine)
            $raw.Write($header, 0, $header.Length)
        }
        $stream.Position = $StartByte
        $stream.CopyTo($raw, 65536)
    } finally {
        $raw.Dispose()
    }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $duplicates = 0L
    $staging = [IO.File]::Open($dedupPath, 'CreateNew', 'Write', 'None')
    try {
        $encoding = if ($StartByte -eq 0) { $utf8 } else { [Text.UTF8Encoding]::new($false) }
        $writer = [IO.StreamWriter]::new($staging, $encoding, 65536, $true)
        try {
            if ($StartByte -eq 0) { $writer.WriteLine(($columns -join ',')) }
            Import-Csv -LiteralPath $dailyRawPath -Encoding UTF8 |
                ConvertTo-Csv -NoTypeInformation |
                Select-Object -Skip 1 |
                ForEach-Object {
                    if ($seen.Add($_)) { $writer.WriteLine($_) } else { $duplicates++ }
                }
        } finally {
            $writer.Dispose()
        }
        $staging.Flush($true)
        return @{ Unique = $seen.Count; Duplicates = $duplicates; Bytes = $staging.Length }
    } finally {
        $staging.Dispose()
    }
}

function Complete-PendingDay {
    $dayStart = $state['DayStartBytes']
    $pending = $state['DayPendingBytes']
    $original = $state['CommittedBytes']
    if (($pending -isnot [long] -and $pending -isnot [int]) -or $pending -le 0 -or
        $pending -ge ($original - $dayStart) -or $stream.Length -lt $dayStart -or
        $stream.Length -gt $original -or -not [IO.File]::Exists($dedupPath)) {
        throw 'No se pudo recuperar la limpieza diaria. Conserve el CSV, el checkpoint y el temporal.'
    }

    $staging = [IO.File]::Open($dedupPath, 'Open', 'Read', 'Read')
    try {
        if ($staging.Length -ne $pending) {
            throw 'El temporal de limpieza diaria esta incompleto. No se modifico el CSV.'
        }
        # The staged tail remains intact until the replacement and checkpoint are durable.
        $stream.SetLength($dayStart)
        $stream.Position = $dayStart
        $staging.CopyTo($stream, 65536)
        $stream.Flush($true)
    } finally {
        $staging.Dispose()
    }
    $state['CommittedBytes'] = $stream.Length
    $state['DayCleanBytes'] = $stream.Length
    [void]$state.Remove('DayPendingBytes')
    Save-Checkpoint
    [IO.File]::Delete($dedupPath)
}

function Complete-CsvDay([string]$NextDay) {
    $length = $state['CommittedBytes']
    $dayStart = $state['DayStartBytes']
    if (-not $KeepDuplicates -and $length -gt $dayStart -and $state['DayCleanBytes'] -ne $length) {
        try {
            $clean = New-DeduplicatedDay $dayStart
            if ($clean.Duplicates -gt 0) {
                if ($clean.Bytes -ge ($length - $dayStart)) {
                    throw 'El tramo depurado no es menor que el original. No se reemplazo.'
                }
                $state['DayPendingBytes'] = $clean.Bytes
                Save-Checkpoint
                Complete-PendingDay
            } else {
                $state['DayCleanBytes'] = $length
                Save-Checkpoint
                [IO.File]::Delete($dedupPath)
            }
            Write-Host "Limpieza UTC $($state['DayUtc']): $($clean.Duplicates) filas duplicadas eliminadas; $($clean.Unique) filas conservadas."
        } finally {
            [IO.File]::Delete($dailyRawPath)
        }
    }
    if ($NextDay -cne $state['DayUtc']) {
        $state['DayUtc'] = $NextDay
        $state['DayStartBytes'] = $state['CommittedBytes']
        [void]$state.Remove('DayCleanBytes')
        Save-Checkpoint
    }
}

function Send-LogsRequest([Net.Http.HttpClient]$Client, [string]$Body, [securestring]$Token) {
    $uri = "https://api.loganalytics.azure.com/v1/workspaces/$WorkspaceId/query"
    $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post, $uri)
    try {
        $credential = [Net.NetworkCredential]::new('', $Token)
        $request.Headers.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $credential.Password)
        $request.Headers.Add('Prefer', 'wait=180')
        $request.Content = [Net.Http.StringContent]::new($Body, $utf8, 'application/json')
        $response = $Client.SendAsync($request).GetAwaiter().GetResult()
        try {
            $code = [int]$response.StatusCode
            return @{
                StatusCode = $code
                RetryAfter = $response.Headers.RetryAfter
                Content = if ($code -eq 200) { $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() }
            }
        } finally {
            $response.Dispose()
        }
    } finally {
        $request.Dispose()
    }
}

function Invoke-LogsWindow([DateTimeOffset]$From, [DateTimeOffset]$To) {
    $fromText = Format-Utc $From
    $toText = Format-Utc $To
    $query = $template.Replace('__EXPORT_FROM__', $fromText).Replace('__EXPORT_TO__', $toText)
    $body = @{ query = $query; timespan = "$fromText/$toText" } | ConvertTo-Json -Compress
    for ($attempt = 0; $attempt -lt 4; $attempt++) {
        if ($null -eq $script:logsToken -or $script:logsToken.ExpiresOn -le [DateTimeOffset]::UtcNow.AddMinutes(5)) {
            $script:logsToken = Get-AzAccessToken -ResourceTypeName OperationalInsights -AsSecureString
        }
        $response = Send-LogsRequest $client $body $script:logsToken.Token
        $httpCode = $response.StatusCode
        if ($httpCode -eq 200) { break }
        if ($httpCode -notin 408, 429, 500, 502, 503, 504 -or $attempt -eq 3) {
            if ($httpCode -in 408, 504) { return @{ SplitReason = "HTTP $httpCode" } }
            throw "Log Analytics devolvio HTTP $httpCode para [$fromText, $toText)."
        }
        $delay = [math]::Pow(2, $attempt + 1)
        $retryAfter = $response.RetryAfter
        if ($null -ne $retryAfter) {
            if ($null -ne $retryAfter.Delta) {
                $delay = [math]::Max($delay, $retryAfter.Delta.TotalSeconds)
            } elseif ($null -ne $retryAfter.Date) {
                $delay = [math]::Max($delay, ($retryAfter.Date - [DateTimeOffset]::UtcNow).TotalSeconds)
            }
        }
        Start-Sleep -Seconds ([math]::Ceiling($delay))
    }

    $data = Read-ExportJson $response.Content
    if ($data['error']) {
        $errorCode = $data['error']['code']
        if ($errorCode -eq 'PartialError') { return @{ SplitReason = $errorCode } }
        throw "La API reporto '$errorCode' para [$fromText, $toText)."
    }
    $result = @($data['tables'] | Where-Object { $_['name'] -ceq 'PrimaryResult' })
    if ($result.Count -ne 1 -or $null -eq $result[0]['rows']) {
        throw "Falta PrimaryResult o sus filas para [$fromText, $toText)."
    }
    $table = $result[0]
    $names = @($table['columns'] | ForEach-Object { $_['name'] })
    if (($names -join ',') -cne ($columns -join ',')) {
        throw 'Las columnas devueltas no coinciden con las 12 columnas esperadas de la consulta.'
    }
    if ($table['rows'].Count -ge 500000) { return @{ SplitReason = '500000 filas' } }
    return @{ Rows = $table['rows'] }
}

function Write-Window([DateTimeOffset]$From, [DateTimeOffset]$To, [IO.StreamWriter]$Writer) {
    $result = Invoke-LogsWindow $From $To
    if ($result.ContainsKey('SplitReason')) {
        $span = $To - $From
        if ($span.TotalSeconds -le 1) {
            throw "El tramo [$(Format-Utc $From), $(Format-Utc $To)) no se pudo exportar: $($result.SplitReason)."
        }
        $mid = $From.AddTicks($span.Ticks -shr 1)
        Write-Verbose "Dividiendo [$(Format-Utc $From), $(Format-Utc $To)): $($result.SplitReason)."
        $first = Write-Window $From $mid $Writer
        $second = Write-Window $mid $To $Writer
        return ($first + $second)
    }
    $fields = [string[]]::new($columns.Count)
    foreach ($row in $result.Rows) {
        if ($null -eq $row -or $row.Count -ne $columns.Count) {
            throw 'La API devolvio una fila con una cantidad de columnas inesperada.'
        }
        for ($i = 0; $i -lt $fields.Count; $i++) {
            $fields[$i] = '"' + ([string]$row[$i]).Replace('"', '""') + '"'
        }
        $Writer.WriteLine([string]::Join(',', $fields))
    }
    return [long]$result.Rows.Count
}

$now = [DateTimeOffset]::UtcNow
$useLastDays = $PSCmdlet.ParameterSetName -eq 'RelativeRange'
$cutoff = if ($PSBoundParameters.ContainsKey('EndUtc')) {
    ConvertTo-UtcDate $EndUtc 'EndUtc'
} else {
    Get-UtcHour ($now.AddHours(-1))
}
$start = if ($useLastDays) {
    $cutoff.AddDays(-$LastDays)
} else {
    ConvertTo-UtcDate $StartUtc 'StartUtc'
}
if ($start -gt $now -or $cutoff -gt $now -or ($EndUtc -and $cutoff -le $start)) {
    throw 'El rango solicitado debe estar en el pasado y EndUtc debe ser posterior a StartUtc.'
}
if ([IO.Path]::GetExtension($OutputPath) -ine '.csv') { throw 'OutputPath debe terminar en .csv.' }
$csvPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$statePath = "$csvPath.state.json"
$dedupPath = "$csvPath.dedup.tmp"
$dailyRawPath = "$csvPath.day.tmp"

$kqlPath = Join-Path $PSScriptRoot 'Get-RO-CAP-Req-Events_ShortV2.kql'
$kql = [IO.File]::ReadAllText($kqlPath)
$timeFilter = [regex]'(?m)^[ \t]*\|[ \t]*where TimeGenerated > ago\(30m\)[ \t]*(?=\r?$)'
$tail = [regex]'(?m)^[ \t]*\|[ \t]*distinct \*[ \t]*\r?\n[ \t]*\|[ \t]*order by UserPrincipalName asc\s*\z'
if ($timeFilter.Matches($kql).Count -ne 1 -or -not $tail.IsMatch($kql)) {
    throw "La estructura del KQL cambio. No se puede adaptar la consulta de forma segura: $kqlPath"
}
$template = $tail.Replace($timeFilter.Replace($kql,
    '| where TimeGenerated >= datetime(__EXPORT_FROM__) and TimeGenerated < datetime(__EXPORT_TO__)'), '')
$sha256 = [Security.Cryptography.SHA256]::Create()
try {
    $queryHash = [BitConverter]::ToString($sha256.ComputeHash($utf8.GetBytes($template))).Replace('-', '')
} finally {
    $sha256.Dispose()
}

[void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($csvPath))
$handler = $null
$client = $null
$stream = $null
$lock = [IO.FileStream]::new("$csvPath.lock", [IO.FileMode]::OpenOrCreate,
    [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 1, [IO.FileOptions]::DeleteOnClose)
try {
    $stream = [IO.File]::Open($csvPath, 'OpenOrCreate', 'ReadWrite', 'Read')
    $identity = @{ WorkspaceId = "$WorkspaceId"; QueryHash = $queryHash }
    if ($useLastDays) {
        $identity['LastDays'] = $LastDays
    } else {
        $identity['StartUtc'] = Format-Utc $start
    }
    if ([IO.File]::Exists($statePath)) {
        $state = Read-ExportJson ([IO.File]::ReadAllText($statePath))
        if ($state['Version'] -notin 1, 2) {
            throw 'La version del checkpoint no es compatible.'
        }
        foreach ($key in $identity.Keys) {
            if ($state[$key] -cne $identity[$key]) {
                throw "El CSV pertenece a otra configuracion ($key). Use el comando original u otro OutputPath."
            }
        }
        if ($useLastDays) {
            # Reanuda el mismo historial aunque la ventana relativa se haya desplazado.
            $start = ConvertTo-UtcDate $state['StartUtc'] 'StartUtc del checkpoint'
        } elseif ($null -ne $state['LastDays']) {
            throw 'El CSV se inicio con LastDays. Use el comando original u otro OutputPath.'
        }
    } else {
        if ($stream.Length -gt 0) { throw 'Ya existe un CSV sin checkpoint. Use otro OutputPath.' }
        $startText = Format-Utc $start
        $state = $identity + @{
            Version = 2; NextUtc = $startText; CommittedBytes = 0L
            DayUtc = $start.ToString('yyyy-MM-dd', $culture); DayStartBytes = 0L
        }
        $state['StartUtc'] = $startText
        Save-Checkpoint
    }
    $next = ConvertTo-UtcDate $state['NextUtc'] 'NextUtc del checkpoint'
    $length = $state['CommittedBytes']
    if ($next -lt $start -or $next -gt $now -or
        ($length -isnot [long] -and $length -isnot [int]) -or $length -lt 0) {
        throw 'El checkpoint no coincide con el CSV. Restaure ambos archivos o use otro OutputPath.'
    }
    $nextDay = $next.ToString('yyyy-MM-dd', $culture)
    if ($state['Version'] -eq 1) {
        $pending = $state['DedupPendingBytes']
        if ($null -ne $pending) {
            if (($pending -isnot [long] -and $pending -isnot [int]) -or $pending -le 0 -or
                $pending -ge $length -or ($stream.Length -ne $length -and $stream.Length -ne $pending)) {
                throw 'No se pudo recuperar el checkpoint de limpieza anterior.'
            }
            if ($stream.Length -eq $pending) { $length = $pending }
        }
        if ($stream.Length -lt $length) {
            throw 'El checkpoint no coincide con el CSV. Restaure ambos archivos o use otro OutputPath.'
        }
        # Older CSVs do not store date boundaries. Keep their committed bytes intact.
        $state['Version'] = 2
        $state['CommittedBytes'] = $length
        $state['DayStartBytes'] = $length
        $state['DayUtc'] = $nextDay
        [void]$state.Remove('DedupPendingBytes')
        [void]$state.Remove('DeduplicatedBytes')
        Save-Checkpoint
    }
    $dayStart = $state['DayStartBytes']
    if (($dayStart -isnot [long] -and $dayStart -isnot [int]) -or $dayStart -lt 0 -or $dayStart -gt $length -or
        ($state['DayUtc'] -cne $nextDay -and
            ($next.UtcDateTime.TimeOfDay -ne [TimeSpan]::Zero -or $next -eq [DateTimeOffset]::MinValue -or
                $state['DayUtc'] -cne $next.AddDays(-1).ToString('yyyy-MM-dd', $culture)))) {
        throw 'El checkpoint diario no coincide con el rango exportado.'
    }
    if ($null -ne $state['DayPendingBytes']) {
        Complete-PendingDay
        $length = $state['CommittedBytes']
    }
    if ($stream.Length -lt $length) {
        throw 'El checkpoint no coincide con el CSV. Restaure ambos archivos o use otro OutputPath.'
    }
    [IO.File]::Delete($dedupPath)
    [IO.File]::Delete($dailyRawPath)
    # Descarta solamente los bytes que se escribieron antes de una interrupcion no confirmada.
    $stream.SetLength($length)
    $stream.Position = $length
    if ($state['DayUtc'] -cne $nextDay) { Complete-CsvDay $nextDay }

    $script:logsToken = $null
    if ($next -lt $cutoff) {
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.AllowAutoRedirect = $false
        $handler.AutomaticDecompression = 'GZip, Deflate'
        if ($isDesktop) { $handler.SslProtocols = [Security.Authentication.SslProtocols]::Tls12 }
        $client = [Net.Http.HttpClient]::new($handler, $false)
        $client.Timeout = [TimeSpan]::FromSeconds(210)
    }
    $dayRows = 0L
    $dayWindows = 0
    while ($next -lt $cutoff) {
        $to = (Get-UtcHour $next).AddHours(1)
        if ($to -gt $cutoff) { $to = $cutoff }
        $writer = [IO.StreamWriter]::new($stream, $utf8, 65536, $true)
        try {
            if ($stream.Position -eq 0) { $writer.WriteLine(($columns -join ',')) }
            $count = Write-Window $next $to $writer
        } finally {
            $writer.Dispose()
        }
        $stream.Flush($true)
        $state['NextUtc'] = Format-Utc $to
        $state['CommittedBytes'] = $stream.Length
        Save-Checkpoint
        Write-Host "[$(Format-Utc $next), $(Format-Utc $to)): $count filas anexadas."
        $dayRows += $count
        $dayWindows++
        if ($to -eq $cutoff -or $to.UtcDateTime.TimeOfDay -eq [TimeSpan]::Zero) {
            $day = $next.ToString('yyyy-MM-dd', $culture)
            Write-Host "Dia UTC $day (esta ejecucion): $dayRows filas anexadas en $dayWindows tramos."
            $dayRows = 0L
            $dayWindows = 0
            if ($to.UtcDateTime.TimeOfDay -eq [TimeSpan]::Zero) {
                Complete-CsvDay ($to.ToString('yyyy-MM-dd', $culture))
            }
        }
        $next = $to
    }
    Complete-CsvDay ($next.ToString('yyyy-MM-dd', $culture))
    Write-Host "CSV: $csvPath | Siguiente inicio UTC: $(Format-Utc $next)"
} finally {
    try {
        if ($null -ne $stream) { $stream.Dispose() }
        if ($null -ne $client) { $client.Dispose() }
        if ($null -ne $handler) { $handler.Dispose() }
    } finally {
        $lock.Dispose()
    }
}
