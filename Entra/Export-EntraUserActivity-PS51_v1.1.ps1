#Requires -Version 5.1
#Requires -PSEdition Desktop

<#
.SYNOPSIS
    Exporta la ultima actividad de usuarios de Entra Workforce desde Windows PowerShell 5.1.
.DESCRIPTION
    Solo lectura en Entra. Usa Microsoft.Graph.Authentication y Microsoft Graph v1.0
    (nube global). Lee /users por paginas de hasta 500, sin consultas por usuario,
    y publica un CSV UTF-8 con BOM solo al terminar. No usa delta ni sign-in logs.

    signInActivity contiene dos ultimos intentos (exitosos o fallidos) y un ultimo
    inicio exitoso de cualquier tipo, cada uno con fecha UTC e ID de solicitud.
    No contiene el ultimo fallo, su resultado o razon, ni el ultimo exito por tipo.
    Los datos pueden tardar en actualizarse. Un campo vacio no prueba inactividad.

    lastPasswordChangeDateTime es la fecha informada por Entra (cambio o creacion
    de la contrasena). En cuentas hibridas no equivale necesariamente a pwdLastSet
    de AD DS; onPremisesLastSyncDateTime corresponde al objeto, no a la contrasena.
    Las cuentas invitadas pueden autenticarse en otro tenant o proveedor.

    El CSV contiene datos de identidad. Guardelo en una ubicacion autorizada,
    no en el repositorio. El script se entrega sin soporte ni garantia.
.PARAMETER TenantId
    GUID del tenant Workforce. Se valida despues del inicio de sesion.
.PARAMETER OutputPath
    Ruta a un CSV nuevo, en un directorio existente. No sobrescribe archivos.
.PARAMETER PageSize
    Usuarios solicitados por pagina: 500 por defecto, maximo de Graph para signInActivity.
.PARAMETER IncludeRisk
    Agrega el estado actual de Identity Protection por ID de usuario, en una consulta
    paginada aparte. Requiere P2, IdentityRiskyUser.Read.All y un rol como Security Reader.
    NotRequested = no consultado; NoRecord = no devuelto por la API, no significa sin riesgo.
.PARAMETER IncludeMFAInfo
    Agrega isMfaRegistered e isMfaCapable desde el informe de registro de metodos.
    Usa AuditLog.Read.All (ya requerido). No verifica si se exigio MFA en una sesion.
    Los campos quedan vacios sin registro o si la cuenta esta deshabilitada.
    El resumen muestra paginas y duracion de las fases opcionales de MFA y riesgo.
.PARAMETER UseDeviceCode
    Usa el inicio por codigo de dispositivo de Microsoft Graph en lugar de abrir
    automaticamente el navegador. Util solo si el tenant permite este flujo.
    Use solo el codigo mostrado en su propia consola y no lo comparta.
.NOTES
    Requiere .NET Framework 4.7.2 o posterior y Microsoft.Graph.Authentication
    2.0 o posterior instalado para Windows PowerShell, no solo para PowerShell 7.
    Para el informe base: Entra ID P1/P2, permisos delegados User.Read.All y
    AuditLog.Read.All con consentimiento administrativo y rol Reports Reader o equivalente.
    El SDK de Graph maneja los reintentos por limitacion de solicitudes (Retry-After).
    Los valores de texto del perfil y de AD DS que Excel podria interpretar como
    formulas se escapan con un apostrofo inicial. Para cruzar resultados, use id.

    CSV field reference (English)

    mail: Email address reported by Entra; it can differ from the sign-in UPN.
    companyName: Company name stored on the Entra user object.
    onPremisesDistinguishedName: Distinguished name (DN) synchronized from AD DS.
    onPremisesDomainName: DNS domain name synchronized from AD DS.
    onPremisesUserPrincipalName: AD DS UPN synchronized to Entra. It can differ
        from userPrincipalName and is not inferred when the source is blank.
    Ext1 through Ext15: Individual values from onPremisesExtensionAttributes
        (extensionAttribute1 through extensionAttribute15). Missing values are blank.
    createdDateTime: UTC time the user object was created in Microsoft Entra ID.
        For synced users, this is not the AD DS account creation time.
    onPremisesLastSyncDateTime: UTC time the user object last synced from
        on-premises AD. This is not a password sync or sign-in timestamp.
    lastPasswordChangeDateTime: UTC time of the latest password creation or
        change recorded by Entra. For hybrid users, it is not authoritative for
        the AD DS pwdLastSet attribute.
    signInSessionsValidFromDateTime: UTC cutoff before which refresh tokens and
        session cookies are invalid. This does not indicate a sign-in.
    lastSignInDateTime: UTC time of the latest interactive sign-in attempt,
        whether successful or unsuccessful.
    lastSignInRequestId: Request ID of that interactive sign-in attempt.
    lastNonInteractiveSignInDateTime: UTC time of the latest non-interactive
        sign-in attempt on behalf of the user, whether successful or unsuccessful.
    lastNonInteractiveSignInRequestId: Request ID of that non-interactive attempt.
    lastSuccessfulSignInDateTime: UTC time of the latest successful sign-in,
        interactive or non-interactive. Microsoft does not backfill this field.
    lastSuccessfulSignInRequestId: Request ID of that successful sign-in.
    riskLastUpdatedDateTime: UTC time when Identity Protection last updated the
        user's risk record; it is not necessarily the time of a risky sign-in.
    mfaReportLastUpdatedDateTime: UTC update time reported for the authentication
        methods registration record; it is not the time of an MFA challenge.
    LastDate: Latest of the three sign-in timestamps and the session validity
        cutoff. A session cutoff is not user activity. The source timestamp is
        preserved as returned by Graph.
    LastDateOrigin: Field that supplied LastDate. For equal timestamps, priority
        is successful sign-in, interactive attempt, non-interactive attempt,
        then session cutoff. Both fields are blank if all four sources are blank.

    Request IDs identify individual sign-in requests, not users or sessions.
    Use them to look up retained sign-in records in the same tenant. They are
    distinct from Correlation ID and do not contain event details.
.EXAMPLE
    .\Export-EntraUserActivity-PS51.ps1 -TenantId '00000000-0000-0000-0000-000000000001' -OutputPath 'C:\Temp\EntraActivity.csv'
.EXAMPLE
    .\Export-EntraUserActivity-PS51.ps1 -TenantId '00000000-0000-0000-0000-000000000001' -OutputPath 'C:\Temp\EntraActivity-MFA.csv' -IncludeMFAInfo -IncludeRisk
.EXAMPLE
    .\Export-EntraUserActivity-PS51.ps1 -TenantId '00000000-0000-0000-0000-000000000001' -OutputPath 'C:\Temp\EntraActivity.csv' -UseDeviceCode
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [guid]$TenantId,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath,

    [ValidateRange(1, 500)]
    [int]$PageSize = 500,

    [switch]$IncludeRisk,

    [switch]$IncludeMFAInfo,

    [switch]$UseDeviceCode
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$signInDateFields = @(
    'lastSuccessfulSignInDateTime', 'lastSignInDateTime',
    'lastNonInteractiveSignInDateTime', 'signInSessionsValidFromDateTime'
)
$graphDateFormats = [string[]]@("yyyy-MM-dd'T'HH:mm:ssK", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK")

function Get-ActivityGraphPage {
    param(
        [uri]$Uri,
        [string]$ExpectedPath
    )

    if (-not $Uri.IsAbsoluteUri -or $Uri.Scheme -ne 'https' -or
        $Uri.Host -ne 'graph.microsoft.com' -or -not $Uri.IsDefaultPort -or
        $Uri.UserInfo -or $Uri.Fragment -or $Uri.AbsolutePath -ne $ExpectedPath) {
        throw "Microsoft Graph devolvio una URL de paginacion no valida para $ExpectedPath."
    }

    $json = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType Json -ErrorAction Stop
    $page = $jsonParser.DeserializeObject($json)
    if ($page -isnot [System.Collections.IDictionary] -or $page['value'] -isnot [array]) {
        throw "Microsoft Graph devolvio una respuesta inesperada para $ExpectedPath."
    }
    return $page
}

function Get-ActivityGraphPages {
    param(
        [string]$Endpoint,
        [string]$Query
    )

    $next = "https://graph.microsoft.com$Endpoint"
    if ($Query) { $next += "?$Query" }
    $visited = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    while ($next) {
        if (-not $visited.Add($next)) {
            throw "Microsoft Graph repitio la URL de paginacion para $Endpoint."
        }
        $page = Get-ActivityGraphPage -Uri $next -ExpectedPath $Endpoint
        $page
        $next = $page['@odata.nextLink']
    }
}

function Protect-ActivityCsvText {
    param([AllowNull()][string]$Text)

    if ($Text -match '^(?:[\t\r\n]|\s*[=+@-])') { return "'$Text" }
    return $Text
}

function New-ActivityRow {
    param(
        [System.Collections.IDictionary]$User,
        [AllowNull()]
        [System.Collections.IDictionary]$Risk,
        [string]$RiskStatus,
        [AllowNull()]
        [object[]]$Mfa,
        [string]$MfaStatus
    )

    $activity = $User['signInActivity']
    if ($null -eq $activity) { $activity = @{} }
    if ($null -eq $Risk) { $Risk = @{} }
    if ($null -eq $Mfa) { $Mfa = [object[]]::new(3) }
    $extensionAttributes = $User['onPremisesExtensionAttributes']
    if ($null -eq $extensionAttributes) { $extensionAttributes = @{} }

    $lastDate = $null
    $lastDateOrigin = $null
    $latestTicks = -1L
    $parsedDate = [DateTimeOffset]::MinValue
    foreach ($field in $signInDateFields) {
        $dateText = if ($field -eq 'signInSessionsValidFromDateTime') { $User[$field] } else { $activity[$field] }
        if ([string]::IsNullOrWhiteSpace($dateText)) { continue }
        if (-not [DateTimeOffset]::TryParseExact(
            $dateText, $graphDateFormats, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsedDate
        )) {
            throw "Microsoft Graph returned an invalid timestamp for $field."
        }
        if ($parsedDate.UtcTicks -gt $latestTicks) {
            $latestTicks = $parsedDate.UtcTicks
            $lastDate = $dateText
            $lastDateOrigin = $field
        }
    }

    $row = [ordered]@{
        id                                    = $User['id']
        userPrincipalName                     = Protect-ActivityCsvText $User['userPrincipalName']
        displayName                           = Protect-ActivityCsvText $User['displayName']
        userType                              = $User['userType']
        accountEnabled                        = $User['accountEnabled']
        createdDateTime                       = $User['createdDateTime']
        externalUserState                     = $User['externalUserState']
        onPremisesSyncEnabled                 = $User['onPremisesSyncEnabled']
        onPremisesLastSyncDateTime            = $User['onPremisesLastSyncDateTime']
        lastPasswordChangeDateTime            = $User['lastPasswordChangeDateTime']
        passwordPolicies                      = $User['passwordPolicies']
        signInSessionsValidFromDateTime       = $User['signInSessionsValidFromDateTime']
        lastSignInDateTime                    = $activity['lastSignInDateTime']
        lastSignInRequestId                   = $activity['lastSignInRequestId']
        lastNonInteractiveSignInDateTime      = $activity['lastNonInteractiveSignInDateTime']
        lastNonInteractiveSignInRequestId     = $activity['lastNonInteractiveSignInRequestId']
        lastSuccessfulSignInDateTime          = $activity['lastSuccessfulSignInDateTime']
        lastSuccessfulSignInRequestId         = $activity['lastSuccessfulSignInRequestId']
        riskLookupStatus                      = $RiskStatus
        riskLevel                             = $Risk['riskLevel']
        riskState                             = $Risk['riskState']
        riskDetail                            = $Risk['riskDetail']
        riskLastUpdatedDateTime               = $Risk['riskLastUpdatedDateTime']
        mfaLookupStatus                       = $MfaStatus
        isMfaRegistered                       = $Mfa[0]
        isMfaCapable                          = $Mfa[1]
        mfaReportLastUpdatedDateTime          = $Mfa[2]
        LastDate                              = $lastDate
        LastDateOrigin                        = $lastDateOrigin
        mail                                  = Protect-ActivityCsvText $User['mail']
        companyName                           = Protect-ActivityCsvText $User['companyName']
        onPremisesDistinguishedName           = Protect-ActivityCsvText $User['onPremisesDistinguishedName']
        onPremisesDomainName                  = Protect-ActivityCsvText $User['onPremisesDomainName']
        onPremisesUserPrincipalName           = Protect-ActivityCsvText $User['onPremisesUserPrincipalName']
    }
    for ($i = 1; $i -le 15; $i++) {
        $row["Ext$i"] = Protect-ActivityCsvText $extensionAttributes["extensionAttribute$i"]
    }
    [pscustomobject]$row
}

if ($TenantId -eq [guid]::Empty) {
    throw 'Especifique un TenantId valido distinto del GUID vacio.'
}

$provider = $null
$drive = $null
$csvPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
    $OutputPath, [ref]$provider, [ref]$drive
)
if ($provider.Name -ne 'FileSystem' -or [IO.Path]::GetExtension($csvPath) -ne '.csv') {
    throw 'OutputPath debe ser una ruta del sistema de archivos con extension .csv.'
}
$directory = [IO.Path]::GetDirectoryName($csvPath)
if (-not [IO.Directory]::Exists($directory)) {
    throw "El directorio de salida no existe: $directory"
}
if (Test-Path -LiteralPath $csvPath) {
    throw "El destino ya existe; elija otro nombre: $csvPath"
}

# Conserva las fechas ISO 8601 como texto y devuelve diccionarios en 5.1.
Add-Type -AssemblyName System.Web.Extensions
$jsonParser = [System.Web.Script.Serialization.JavaScriptSerializer]::new()
$jsonParser.MaxJsonLength = 16MB

Import-Module Microsoft.Graph.Authentication -MinimumVersion 2.0 -ErrorAction Stop
$scopes = @('User.Read.All', 'AuditLog.Read.All')
if ($IncludeRisk) { $scopes += 'IdentityRiskyUser.Read.All' }
$connection = @{
    TenantId     = $TenantId.ToString()
    Scopes       = $scopes
    ContextScope = 'Process'
    Environment  = 'Global'
    NoWelcome    = $true
}
if ($UseDeviceCode) { $connection.UseDeviceCode = $true }
Connect-MgGraph @connection
$context = Get-MgContext
if (-not $context -or $context.TenantId -ne $TenantId.ToString() -or $context.AuthType -ne 'Delegated') {
    throw 'No se obtuvo una conexion delegada para el tenant indicado.'
}
foreach ($scope in $scopes) {
    if ($scope -notin $context.Scopes) {
        throw "Falta el permiso delegado $scope en la conexion a Microsoft Graph."
    }
}

$started = [Diagnostics.Stopwatch]::StartNew()
$phase = @{ RiskPages = 0; MFAPages = 0 }
$riskElapsed = $null
$mfaElapsed = $null
$riskById = [System.Collections.Generic.Dictionary[guid, System.Collections.IDictionary]]::new()
if ($IncludeRisk) {
    $riskTimer = [Diagnostics.Stopwatch]::StartNew()
    Write-Verbose 'Consultando el estado actual de Identity Protection.'
    $riskQuery = '$top=500&$select=id,riskLevel,riskState,riskDetail,riskLastUpdatedDateTime'
    Get-ActivityGraphPages -Endpoint '/v1.0/identityProtection/riskyUsers' -Query $riskQuery |
        ForEach-Object {
            $phase.RiskPages++
            foreach ($risk in $_['value']) {
                $riskById[[guid]$risk['id']] = $risk
            }
        }
    $riskElapsed = $riskTimer.Elapsed
}

$mfaById = [System.Collections.Generic.Dictionary[guid, object[]]]::new()
if ($IncludeMFAInfo) {
    $mfaTimer = [Diagnostics.Stopwatch]::StartNew()
    Write-Verbose 'Consultando el informe de registro y capacidad de MFA.'
    Get-ActivityGraphPages -Endpoint '/v1.0/reports/authenticationMethods/userRegistrationDetails' |
        ForEach-Object {
            $phase.MFAPages++
            foreach ($registration in $_['value']) {
                $mfaById[[guid]$registration['id']] = @(
                    $registration['isMfaRegistered'], $registration['isMfaCapable'], $registration['lastUpdatedDateTime']
                )
            }
            if ($phase.MFAPages % 25 -eq 0) {
                Write-Verbose "MFA: $($phase.MFAPages) paginas leidas."
            }
        }
    $mfaElapsed = $mfaTimer.Elapsed
}

$userFields = @(
    'id', 'userPrincipalName', 'displayName', 'userType', 'accountEnabled', 'createdDateTime',
    'externalUserState', 'onPremisesSyncEnabled', 'onPremisesLastSyncDateTime',
    'lastPasswordChangeDateTime', 'passwordPolicies', 'signInSessionsValidFromDateTime', 'signInActivity',
    'mail', 'companyName', 'onPremisesDistinguishedName', 'onPremisesDomainName',
    'onPremisesUserPrincipalName', 'onPremisesExtensionAttributes'
)
$usersQuery = '$top={0}&$select={1}' -f $PageSize, ($userFields -join ',')
$partialPath = Join-Path $directory ('.entra-user-activity-{0}.partial' -f [guid]::NewGuid())
$seenUsers = [System.Collections.Generic.HashSet[guid]]::new()
$stats = @{ Pages = 0; Users = 0; DuplicateRows = 0; WithActivity = 0; WithRiskRecord = 0; WithMFARecord = 0 }

try {
    Get-ActivityGraphPages -Endpoint '/v1.0/users' -Query $usersQuery |
        ForEach-Object {
            $stats.Pages++
            foreach ($user in $_['value']) {
                $id = [guid]$user['id']
                if (-not $seenUsers.Add($id)) {
                    $stats.DuplicateRows++
                    continue
                }

                $risk = $null
                $riskStatus = 'NotRequested'
                if ($IncludeRisk) {
                    if ($riskById.TryGetValue($id, [ref]$risk)) {
                        $riskStatus = 'Record'
                        $stats.WithRiskRecord++
                    }
                    else {
                        $riskStatus = 'NoRecord'
                    }
                }
                $mfa = $null
                $mfaStatus = 'NotRequested'
                if ($IncludeMFAInfo) {
                    if ($false -eq $user['accountEnabled'] -and $null -ne $user['accountEnabled']) {
                        $mfaStatus = 'AccountDisabled'
                    }
                    elseif ($mfaById.TryGetValue($id, [ref]$mfa)) {
                        $mfaStatus = 'Record'
                        $stats.WithMFARecord++
                    }
                    else {
                        $mfaStatus = 'NoRecord'
                    }
                }
                $row = New-ActivityRow -User $user -Risk $risk -RiskStatus $riskStatus -Mfa $mfa -MfaStatus $mfaStatus
                if ($row.lastSignInDateTime -or $row.lastNonInteractiveSignInDateTime -or $row.lastSuccessfulSignInDateTime) {
                    $stats.WithActivity++
                }
                $stats.Users++
                $row
            }
            if ($stats.Pages -eq 1 -or $stats.Pages % 10 -eq 0) {
                Write-Progress -Activity 'Exportando actividad de Entra' -Status "$($stats.Users) usuarios, $($stats.Pages) paginas"
            }
        } | Export-Csv -LiteralPath $partialPath -NoClobber -NoTypeInformation -Encoding UTF8

    if ($stats.Users -eq 0) {
        $header = New-ActivityRow -User @{} | ConvertTo-Csv -NoTypeInformation | Select-Object -First 1
        Set-Content -LiteralPath $partialPath -Value $header -Encoding UTF8
    }
    elseif ($stats.WithActivity -eq 0) {
        Write-Warning 'Graph no devolvio fechas de actividad para ninguna cuenta. Revise permisos, licencia y cobertura antes de usar el informe.'
    }
    if ($stats.DuplicateRows -gt 0) {
        Write-Warning "Graph repitio $($stats.DuplicateRows) cuentas; el CSV conserva la primera fila de cada id."
    }

    [IO.File]::Move($partialPath, $csvPath)
}
finally {
    Write-Progress -Activity 'Exportando actividad de Entra' -Completed
    if (Test-Path -LiteralPath $partialPath) {
        Remove-Item -LiteralPath $partialPath -ErrorAction Continue
    }
}

[pscustomobject]@{
    TenantId       = $TenantId
    OutputPath     = $csvPath
    Users          = $stats.Users
    UserPages      = $stats.Pages
    WithActivity   = $stats.WithActivity
    RiskQueried    = $IncludeRisk.IsPresent
    WithRiskRecord = $stats.WithRiskRecord
    RiskPages      = $phase.RiskPages
    RiskElapsed    = $riskElapsed
    MFAQueried     = $IncludeMFAInfo.IsPresent
    WithMFARecord  = $stats.WithMFARecord
    MFAPages       = $phase.MFAPages
    MFAElapsed     = $mfaElapsed
    Elapsed        = $started.Elapsed
}
