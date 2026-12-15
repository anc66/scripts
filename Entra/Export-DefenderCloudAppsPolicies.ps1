#requires -Version 7.5

<#
.SYNOPSIS
    Exporta las politicas de Entra que tienen Conditional Access App Control configurado.
.DESCRIPTION
    Usa Microsoft Graph v1.0 en la nube comercial. Conserva todas las propiedades
    que devuelve Graph para cada politica coincidente, incluso si la politica o
    el control de sesion estan deshabilitados.

    Opcionalmente archiva una copia sin cambios del inventario exportado desde
    Defender > Cloud Apps > Policies > Policy management > All policies > Export.
    Quite los filtros del portal antes de exportar. El script no valida el alcance
    de ese archivo ni extrae la configuracion nativa de las politicas de Defender.
.PARAMETER TenantId
    ID (GUID) del tenant de Entra. Requiere Microsoft.Graph.Authentication,
    consentimiento para Policy.Read.All y un rol compatible, como Security Reader.
.PARAMETER DefenderExportPath
    Ruta al archivo generado con Export en el portal de Defender.
.PARAMETER PortalOnly
    Archiva el inventario del portal sin llamar a Microsoft Graph.
.PARAMETER OutputDirectory
    Carpeta base de salida. Por defecto: LocalAppData\MDCA-PolicyExports.
.EXAMPLE
    pwsh -NoProfile -File .\Export-DefenderCloudAppsPolicies.ps1 -TenantId 00000000-0000-0000-0000-000000000001
.EXAMPLE
    pwsh -NoProfile -File .\Export-DefenderCloudAppsPolicies.ps1 -PortalOnly -DefenderExportPath '.\Policies.csv'
#>
[CmdletBinding(DefaultParameterSetName = 'Graph')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Graph')]
    [guid]$TenantId,

    [Parameter(ParameterSetName = 'Graph')]
    [Parameter(Mandatory, ParameterSetName = 'Portal')]
    [ValidateNotNullOrEmpty()]
    [string]$DefenderExportPath,

    [Parameter(Mandatory, ParameterSetName = 'Portal')]
    [switch]$PortalOnly,

    [ValidateNotNullOrEmpty()]
    [string]$OutputDirectory = (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'MDCA-PolicyExports')
)

$ErrorActionPreference = 'Stop'
$portalFile = if ($PSBoundParameters.ContainsKey('DefenderExportPath')) {
    Get-Item -LiteralPath $DefenderExportPath
}
if ($portalFile -and ($portalFile -isnot [System.IO.FileInfo])) {
    throw 'DefenderExportPath debe apuntar a un archivo local.'
}

$entra = $null
if ($PSCmdlet.ParameterSetName -eq 'Graph') {
    if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
        throw 'Instale el modulo: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
    }
    Import-Module Microsoft.Graph.Authentication
    if (Get-MgContext) {
        throw 'Ejecute el script en un proceso nuevo con pwsh -NoProfile -File para no cambiar la sesion actual de Graph.'
    }

    $endpoint = 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies'
    $next = $endpoint
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $policies = [System.Collections.Generic.List[object]]::new()
    $scanned = 0

    Connect-MgGraph -TenantId $TenantId.ToString() -Environment Global `
        -Scopes 'Policy.Read.All' -ContextScope Process -NoWelcome | Out-Null
    try {
        while ($next) {
            $uri = [uri]$next
            if (-not $uri.IsAbsoluteUri -or $uri.Scheme -ne 'https' -or
                $uri.Host -ne 'graph.microsoft.com' -or -not $uri.IsDefaultPort -or
                $uri.UserInfo -or -not $seen.Add($next)) {
                throw 'Microsoft Graph devolvio un enlace de paginacion inesperado o repetido.'
            }

            $json = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType Json
            $page = ConvertFrom-Json -InputObject $json -AsHashtable -DateKind String
            if ($page.value -isnot [array]) {
                throw 'Microsoft Graph no devolvio una coleccion de politicas valida.'
            }
            foreach ($policy in $page.value) {
                $scanned++
                if ($null -ne $policy.sessionControls.cloudAppSecurity) {
                    $policies.Add($policy)
                }
            }
            $next = $page['@odata.nextLink']
        }
    }
    finally {
        Disconnect-MgGraph | Out-Null
    }

    $entra = [ordered]@{
        tenantId              = $TenantId.ToString()
        endpoint              = $endpoint
        policiesScanned       = $scanned
        policiesExported      = $policies.Count
        policies              = $policies.ToArray()
    }
}

$runName = '{0:yyyyMMddTHHmmssZ}-{1}' -f [datetime]::UtcNow, [guid]::NewGuid().ToString('N')
$directory = New-Item -Path (Join-Path $OutputDirectory $runName) -ItemType Directory -Force
$portalInventory = $null
if ($portalFile) {
    $portalInventory = 'DefenderPortal-' + $portalFile.Name
    Copy-Item -LiteralPath $portalFile.FullName -Destination (Join-Path $directory.FullName $portalInventory)
}

$report = [ordered]@{
    exportedAtUtc = [datetime]::UtcNow.ToString('o')
    entra = $entra
    defenderForCloudApps = [ordered]@{
        nativeConfigurationExported = $false
        portalInventoryFile          = $portalInventory
        limitation                   = 'No hay una API publica documentada para exportar la configuracion nativa. El archivo del portal se conserva como inventario, sin validar su alcance.'
    }
}

$reportPath = Join-Path $directory.FullName 'PolicyExport.json'
ConvertTo-Json -InputObject $report -Depth 100 -WarningAction Stop |
    Set-Content -LiteralPath $reportPath -Encoding utf8
Get-Item -LiteralPath $reportPath
