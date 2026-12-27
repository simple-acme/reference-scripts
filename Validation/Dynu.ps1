<#
.SYNOPSIS
Add or remove a DNS TXT record at Dynu for simple-acme DNS-01 validation.

.DESCRIPTION
Intended to be run by the script validation plugin of simple-acme. After creating
a record, it waits until all of the zone's name servers return it.

Requires Windows (Resolve-DnsName) and a Dynu API key, available at
https://www.dynu.com/en-US/ControlPanel/APICredentials

Adapted from the Dynu plugin of Posh-ACME. See its license terms:
https://github.com/rmbolger/Posh-ACME/blob/main/LICENSE

.PARAMETER Task
create or delete

.PARAMETER Identifier
The host name being validated. Accepted for the default argument order, not used.

.PARAMETER RecordName
The fully qualified name of the TXT record.

.PARAMETER Token
The value of the TXT record.

.PARAMETER ApiKey
The Dynu API key. Store it in the simple-acme secret vault.

.PARAMETER SettleSeconds
Extra wait after the record is visible on all name servers (default 60).

.PARAMETER TimeoutSeconds
How long to wait for the record to become visible (default 300). Keep the total
below Script.Timeout in settings.json (default 600).

.EXAMPLE
Dynu.ps1 create {Identifier} {RecordName} "{Token}" {vault://json/dynu-apikey}

.EXAMPLE
Dynu.ps1 delete {Identifier} {RecordName} "{Token}" {vault://json/dynu-apikey}
#>
param(
    [Parameter(Mandatory)][ValidateSet('create', 'delete')][string]$Task,
    [Parameter(Mandatory)][string]$Identifier,
    [Parameter(Mandatory)][string]$RecordName,
    [Parameter(Mandatory)][string]$Token,
    [Parameter(Mandatory)][string]$ApiKey,
    [int]$SettleSeconds = 60,
    [int]$TimeoutSeconds = 300
)

$ErrorActionPreference = 'Stop'

$ApiBase = 'https://api.dynu.com/v2'
$Headers = @{
    Accept    = 'application/json'
    'API-Key' = $ApiKey
}

function Get-DnsTxtDynu {
    param([Parameter(Mandatory)][string]$RecordName)

    Invoke-RestMethod "$ApiBase/dns/record/$($RecordName)?recordType=TXT" -Headers $Headers
}

function Add-DnsTxtDynu {
    param(
        [Parameter(Mandatory)][string]$RecordName,
        [Parameter(Mandatory)][string]$TxtValue
    )

    $response = Get-DnsTxtDynu $RecordName

    if ($response.dnsRecords -and $TxtValue -in $response.dnsRecords.textData) {
        Write-Host "Record $RecordName already contains the value"
        return
    }

    # take the zone ID from an existing record, otherwise look it up
    if ($response.dnsRecords.Count -gt 0) {
        $zoneId = $response.dnsRecords[0].domainId
        $node   = $response.dnsRecords[0].nodeName
    } else {
        $zone = Invoke-RestMethod "$ApiBase/dns/getroot/$RecordName" -Headers $Headers
        if (-not $zone.id) { throw "No zone info returned for $RecordName from Dynu" }
        $zoneId = $zone.id
        $node   = $zone.node
    }

    $body = @{
        nodeName   = $node
        recordType = 'TXT'
        textData   = $TxtValue
        state      = $true
    } | ConvertTo-Json -Compress

    Write-Host "Adding TXT record for $RecordName"
    Invoke-RestMethod "$ApiBase/dns/$zoneId/record" -Method Post -Body $body `
        -Headers $Headers -ContentType 'application/json' | Out-Null
}

function Remove-DnsTxtDynu {
    param(
        [Parameter(Mandatory)][string]$RecordName,
        [Parameter(Mandatory)][string]$TxtValue
    )

    $response = Get-DnsTxtDynu $RecordName
    $records  = @($response.dnsRecords | Where-Object { $_.textData -eq $TxtValue })

    foreach ($record in $records) {
        Write-Host "Deleting TXT record for $RecordName"
        Invoke-RestMethod "$ApiBase/dns/$($record.domainId)/record/$($record.id)" -Method Delete `
            -Headers $Headers | Out-Null
    }
}

function Wait-DnsTxt {
    param(
        [Parameter(Mandatory)][string]$RecordName,
        [Parameter(Mandatory)][string]$TxtValue,
        [int]$TimeoutSec = 300,
        [int]$SettleSec = 60
    )

    # walk up the name until we find the name servers
    $zone = $RecordName
    do {
        $zone = $zone.Substring($zone.IndexOf('.') + 1)
        $ns = @(Resolve-DnsName $zone -Type NS -DnsOnly -ErrorAction SilentlyContinue |
            Where-Object Type -eq 'NS')
    } until ($ns -or $zone -notmatch '\.')

    $ips = @(foreach ($server in $ns.NameHost) {
        (Resolve-DnsName $server -Type A -DnsOnly -ErrorAction SilentlyContinue |
            Where-Object Type -eq 'A').IPAddress
    })
    if (-not $ips) { throw "No name servers found for $RecordName" }

    # require 3 clean passes in a row across every server
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $passes = 0
    while ($passes -lt 3) {
        if ((Get-Date) -gt $deadline) { throw "TXT record not consistently visible for $RecordName" }
        Start-Sleep -Seconds 10

        $missing = @($ips | Where-Object {
            $TxtValue -notin (Resolve-DnsName $RecordName -Type TXT -Server $_ -DnsOnly -ErrorAction SilentlyContinue).Strings
        })

        if ($missing) {
            $passes = 0
            Write-Host "Missing on: $($missing -join ', ')"
        } else {
            $passes++
        }
    }

    Write-Host "Record visible on all name servers, waiting $SettleSec more seconds"
    Start-Sleep -Seconds $SettleSec
}

$RecordName = $RecordName.ToLower()

switch ($Task) {
    'create' {
        Add-DnsTxtDynu $RecordName $Token
        Wait-DnsTxt $RecordName $Token -TimeoutSec $TimeoutSeconds -SettleSec $SettleSeconds
    }
    'delete' {
        Remove-DnsTxtDynu $RecordName $Token
    }
}
