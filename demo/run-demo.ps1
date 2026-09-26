# Agent Notary - Windows demo. NO bash, NO curl, NO jq required.
#
# Reproducible from a clean clone with:
#   mvn -q package
#   powershell -ExecutionPolicy Bypass -File demo\run-demo.ps1
#
# Registers one mandate (per-transaction max 100.00 USD, per-day max 250.00 USD, currency USD, one
# denied counterparty), submits three actions where the THIRD violates the per-transaction limit,
# writes the three actas, and runs the offline verifier CLI on all three: PASS, PASS, FAIL (rule named).
#
# WHY THIS FILE EXISTS. demo/run-demo.sh needs bash, curl AND jq on PATH plus a Java 21 JAVA_HOME. On a
# stock Windows machine none of bash, curl-the-real-one or jq is a given, and the 2026-09-17 independent
# verification called that out as the thing most likely to turn a 5-minute partner demo into 40 minutes
# of debugging someone's PATH. This script needs only PowerShell 5.1 (shipped with Windows) and a Java 21
# JDK. It is intentionally a PARALLEL implementation of run-demo.sh, not a wrapper around it.

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot  = Split-Path -Parent $ScriptDir
$OutputDir = Join-Path $RepoRoot 'demo\output'
$AppJar    = Join-Path $RepoRoot 'notary-app\target\notary-app-0.1.0-beta1.jar'
$CliJar    = Join-Path $RepoRoot 'acta-verify-cli\target\acta-verify.jar'
$Port      = if ($env:DEMO_PORT) { $env:DEMO_PORT } else { '8089' }
$BaseUrl   = "http://127.0.0.1:$Port"

# ---- Java 21, resolved and CHECKED (same PLATFORM NOTE as run-demo.sh) -------------------------------
# On the machine this was built on, the bare `java` on PATH is a JDK 17 while JAVA_HOME points at a real
# JDK 21. Prefer JAVA_HOME, and either way check the major version so a mismatch fails loudly HERE rather
# than as an opaque UnsupportedClassVersionError later.
if ($env:JAVA_HOME -and (Test-Path (Join-Path $env:JAVA_HOME 'bin\java.exe'))) {
    $JavaBin = Join-Path $env:JAVA_HOME 'bin\java.exe'
} else {
    $JavaBin = 'java'
}

# PowerShell gotcha that WILL bite whoever edits this next: with $ErrorActionPreference = 'Stop', ANY
# native program writing to stderr raises a terminating error - and `java -version` writes its banner to
# stderr by design. So every native invocation in this script runs through Invoke-Native, which drops to
# 'Continue' for the duration and hands back the exit code. Keeping 'Stop' for the cmdlets is what makes
# a failed HTTP call abort instead of limping on.
function Invoke-Native {
    param([Parameter(Mandatory = $true)][string[]]$Arguments, [switch]$Capture)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        if ($Capture) {
            $output = & $script:JavaBin @Arguments 2>&1 | Out-String
            return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $output }
        }
        & $script:JavaBin @Arguments 2>&1 | ForEach-Object { Write-Host $_ }
        return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = '' }
    } finally {
        $ErrorActionPreference = $prev
    }
}

# SECOND PowerShell gotcha, and this one silently produces an UNVERIFIABLE acta file. In Windows
# PowerShell 5.1, `Set-Content -Encoding UTF8` writes a UTF-8 BYTE ORDER MARK. Jackson refuses a JSON
# document that starts with U+FEFF, so every acta this script wrote was rejected by the very CLI the demo
# then runs - measured, on the first run of this file: "Unexpected character ('?' (code 65279 / 0xfeff))"
# on all three actas. Every JSON file here is therefore written through .NET with an explicit
# BOM-less UTF8Encoding. Do not swap this back to Set-Content.
function Write-Utf8NoBom {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Content)
    [System.IO.File]::WriteAllText($Path, $Content, (New-Object System.Text.UTF8Encoding($false)))
}

$versionLine = (Invoke-Native -Arguments @('-version') -Capture).Output.Split("`n")[0].Trim()
if ($versionLine -notmatch '"(21|2[2-9]|[3-9][0-9])') {
    Write-Error "resolved java ($JavaBin) is not Java 21+: $versionLine`nSet JAVA_HOME to a Java 21 JDK and retry."
}
Write-Host "Java: $versionLine  ($JavaBin)"

foreach ($jar in @($AppJar, $CliJar)) {
    if (-not (Test-Path $jar)) {
        Write-Error "build artifacts not found. Run 'mvn -q package' from the repo root first.`n  expected: $jar"
    }
}

if (Test-Path $OutputDir) { Remove-Item -Recurse -Force $OutputDir }
New-Item -ItemType Directory -Path $OutputDir | Out-Null

# The notary key lives OUTSIDE the repo, in a fresh temp directory for this run (a real deployment would
# point this at a durable, backed-up location). NotaryKeyManager fails closed if this is unset.
$KeyDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agent-notary-demo-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $KeyDir | Out-Null
$env:AGENT_NOTARY_KEY_DIR = $KeyDir
$env:AGENT_NOTARY_ALLOW_PLAINTEXT_KEY = "true"   # throwaway demo key only: the explicit plaintext opt-in; never for a real notary key

# Since 2026-09-24 the notary refuses to start without an API key and answers 401 to any request without
# one. The demo generates a RANDOM key for its one principal on every run (there is no fixed key in this
# repo), hands it to the notary through the environment, and sends it on its own requests as a header. It
# is never printed and never on a command line.
$demoKeyBytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($demoKeyBytes)
$DemoApiKey = [Convert]::ToBase64String($demoKeyBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
$env:FIDEZ_API_KEYS = "acme-corp=$DemoApiKey"
$AuthHeaders = @{ Authorization = "Bearer $DemoApiKey" }
Write-Host 'clave de demo generada, no reutilizar'

$AppLog = Join-Path $OutputDir 'notary-app.log'
Write-Host "Starting the notary service on port $Port (log: $AppLog, keys: $KeyDir)..."
$app = Start-Process -FilePath $JavaBin `
    -ArgumentList @('-jar', $AppJar, "--server.port=$Port") `
    -RedirectStandardOutput $AppLog -RedirectStandardError "$AppLog.err" `
    -PassThru -NoNewWindow

function Stop-App {
    if ($script:app -and -not $script:app.HasExited) {
        Stop-Process -Id $script:app.Id -Force -ErrorAction SilentlyContinue
        $script:app.WaitForExit(10000) | Out-Null
    }
}

try {
    Write-Host 'Waiting for the notary service to come up...'
    $ready = $false
    foreach ($attempt in 1..60) {
        try {
            Invoke-WebRequest -Uri "$BaseUrl/api/notary/public-key" -UseBasicParsing -TimeoutSec 2 | Out-Null
            $ready = $true
            break
        } catch {
            Start-Sleep -Seconds 1
        }
    }
    if (-not $ready) { Write-Error "the notary service did not come up within 60s. See $AppLog" }
    Write-Host 'Notary service is up.'
    Write-Host ''

    $pemPath = Join-Path $OutputDir 'notary-public-key.pem'
    Invoke-WebRequest -Uri "$BaseUrl/api/notary/public-key" -UseBasicParsing -OutFile $pemPath
    Write-Host "Notary public key saved to $pemPath"
    Write-Host ''

    Write-Host "Registering one mandate: per-transaction max 100.00 USD, per-day max 250.00 USD, currency USD, denies 'blocked-vendor'..."
    $mandateRequest = @{
        principalId                    = 'acme-corp'
        agentId                        = 'agent-007'
        validFrom                      = '2026-01-01T00:00:00Z'
        validUntil                     = '2027-01-01T00:00:00Z'
        perTransactionMaxMinor         = 10000
        perDayMaxMinor                 = 25000
        allowedCurrencies              = @('USD')
        counterpartyAllowList          = @()
        counterpartyDenyList           = @('blocked-vendor')
        approvalRequiredThresholdMinor = $null
        openingBalanceMinor            = 100000
    } | ConvertTo-Json -Depth 5

    $mandate = Invoke-RestMethod -Method Post -Uri "$BaseUrl/api/mandates" -Headers $AuthHeaders `
        -ContentType 'application/json' -Body $mandateRequest
    Write-Utf8NoBom -Path (Join-Path $OutputDir 'mandate.json') -Content ($mandate | ConvertTo-Json -Depth 10)
    Write-Host "Mandate registered: $($mandate.mandateId) v$($mandate.version)"
    Write-Host ''

    function Submit-Action {
        param([string]$Label, [string]$Counterparty, [long]$AmountMinor)

        $body = @{
            mandateId       = $mandate.mandateId
            mandateVersion  = $mandate.version
            actionType      = 'pay'
            counterpartyId  = $Counterparty
            amountMinor     = $AmountMinor
            currency        = 'USD'
            railReference   = 'rail-ref-demo'
            agentIntentHash = 'intent-hash-demo'
            # v3: the client's own idempotency key. A retry of the SAME ref returns the SAME acta instead
            # of debiting the principal twice.
            clientActionRef = "demo-$Label"
        } | ConvertTo-Json -Depth 5

        $acta = Invoke-RestMethod -Method Post -Uri "$BaseUrl/api/actions" -Headers $AuthHeaders `
            -ContentType 'application/json' -Body $body
        $path = Join-Path $OutputDir "$Label.json"
        Write-Utf8NoBom -Path $path -Content ($acta | ConvertTo-Json -Depth 20)
        $allPass = @($acta.verdicts | Where-Object { -not $_.pass }).Count -eq 0
        Write-Host "  $Label -> acta $($acta.actaId), allPass=$allPass"
        return $path
    }

    Write-Host 'Submitting three actions (the third exceeds the 100.00 USD per-transaction limit)...'
    $acta1 = Submit-Action -Label 'acta1' -Counterparty 'vendor-a' -AmountMinor 4000
    $acta2 = Submit-Action -Label 'acta2' -Counterparty 'vendor-b' -AmountMinor 4000
    $acta3 = Submit-Action -Label 'acta3' -Counterparty 'vendor-c' -AmountMinor 15000
    Write-Host ''

    Write-Host '===== The three actas ====='
    foreach ($f in @($acta1, $acta2, $acta3)) {
        Write-Host "--- $f ---"
        Get-Content -Raw $f | Write-Host
        Write-Host ''
    }

    Write-Host '===== Offline verifier CLI (java -jar acta-verify.jar <acta.json> <notary-public-key.pem>) ====='
    $results = @()
    foreach ($f in @($acta1, $acta2, $acta3)) {
        Write-Host ''
        Write-Host "--- verifying $f ---"
        $run = Invoke-Native -Arguments @('-jar', $CliJar, $f, $pemPath)
        if ($run.ExitCode -eq 0) { $results += 'PASS' } else { $results += 'FAIL' }
    }

    Write-Host ''
    Write-Host '===== Full-chain, pair-aware verification ====='
    Write-Host "acta2's declared previousHash is checked against acta1's ACTUAL hash (not just against itself):"
    Invoke-Native -Arguments @('-jar', $CliJar, $acta2, $pemPath, $acta1) | Out-Null
    Write-Host ''

    Write-Host '===== Demo summary ====='
    Write-Host "acta1 (vendor-a, 40.00 USD):  $($results[0])"
    Write-Host "acta2 (vendor-b, 40.00 USD):  $($results[1])"
    Write-Host "acta3 (vendor-c, 150.00 USD): $($results[2]) (expected: FAIL, rule MANDATE_RESPECTED / PER_TRANSACTION_MAX_EXCEEDED)"

    if ($results[0] -eq 'PASS' -and $results[1] -eq 'PASS' -and $results[2] -eq 'FAIL') {
        Write-Host ''
        Write-Host 'DEMO OK: PASS, PASS, FAIL as expected.'
        exit 0
    } else {
        Write-Host ''
        Write-Host 'DEMO MISMATCH: expected PASS, PASS, FAIL.' -ForegroundColor Red
        exit 1
    }
} finally {
    Stop-App
}
