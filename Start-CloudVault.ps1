param(
    [ValidateSet('h2', 'postgres')]
    [string] $Database = 'h2',
    [string] $StateRoot = $PSScriptRoot
)

$ErrorActionPreference = 'Stop'
$project = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$state = (Resolve-Path -LiteralPath $StateRoot).Path
$localRoot = Join-Path $env:LOCALAPPDATA 'CloudVault'
$runRoot = Join-Path $localRoot 'run'
$witnessRoot = Join-Path $env:LOCALAPPDATA 'CloudVaultWitness'
$jar = Join-Path $project 'backend/target/cloud-security-system-1.0.0.jar'
$node = (Get-Command node.exe).Source
$java = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin/java.exe' } else { (Get-Command java.exe).Source }

if (!(Test-Path -LiteralPath $jar)) {
    throw 'Build the backend first with mvn -f backend/pom.xml package.'
}
foreach ($port in 8080, 5173, 8787) {
    if (Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue) {
        throw "Port $port is in use. Stop the existing CloudVault process on that port first."
    }
}
if ($Database -eq 'postgres') {
    $dbSettingsPath = Join-Path $localRoot 'postgres-connection.json'
    $dbSecretPath = Join-Path $localRoot 'postgres-app-password.dpapi'
    $dbSettings = if (Test-Path -LiteralPath $dbSettingsPath) {
        Get-Content -LiteralPath $dbSettingsPath -Raw | ConvertFrom-Json
    }
    $dbUrl = if ($env:CLOUDVAULT_DB_URL) { $env:CLOUDVAULT_DB_URL } else { $dbSettings.url }
    $dbUser = if ($env:CLOUDVAULT_DB_USERNAME) { $env:CLOUDVAULT_DB_USERNAME } else { $dbSettings.username }
    $dbPassword = $env:CLOUDVAULT_DB_PASSWORD
    if (!$dbPassword -and (Test-Path -LiteralPath $dbSecretPath)) {
        $secure = (Get-Content -LiteralPath $dbSecretPath -Raw).Trim() | ConvertTo-SecureString
        $dbPassword = [System.Net.NetworkCredential]::new('', $secure).Password
    }
    if (!$dbUrl -or !$dbUser -or !$dbPassword) {
        throw 'Configure CLOUDVAULT_DB_URL, CLOUDVAULT_DB_USERNAME and CLOUDVAULT_DB_PASSWORD for PostgreSQL.'
    }
}

New-Item -ItemType Directory -Force -Path $runRoot, $witnessRoot | Out-Null
$backendJar = Join-Path $runRoot 'cloudvault-backend.jar'
Copy-Item -LiteralPath $jar -Destination $backendJar -Force

function Get-CloudVaultSecret($path, $encoding) {
    if (!(Test-Path -LiteralPath $path)) {
        $random = & $node -e "process.stdout.write(require('node:crypto').randomBytes(48).toString(process.argv[1]))" $encoding
        ConvertTo-SecureString -AsPlainText -Force $random | ConvertFrom-SecureString | Set-Content -LiteralPath $path
    }
    $secure = (Get-Content -LiteralPath $path -Raw).Trim() | ConvertTo-SecureString
    return [System.Net.NetworkCredential]::new('', $secure).Password
}

function Start-CloudVaultProcess($name, $binary, $arguments, $directory) {
    $options = @{
        FilePath = $binary
        ArgumentList = $arguments
        WorkingDirectory = $directory
        WindowStyle = 'Hidden'
        RedirectStandardOutput = Join-Path $runRoot "$name.log"
        RedirectStandardError = Join-Path $runRoot "$name.err.log"
        PassThru = $true
    }
    Start-Process @options
}

$previous = @{}
foreach ($name in 'CLOUDVAULT_WITNESS_TOKEN', 'CLOUDVAULT_WITNESS_DB', 'CLOUDVAULT_WITNESS_URL',
    'CLOUDVAULT_WITNESS_HOST', 'CLOUDVAULT_WITNESS_PORT', 'CLOUDVAULT_WITNESS_ORIGINS',
    'VITE_CLOUDVAULT_WITNESS_URL', 'CLOUDVAULT_BACKEND_URL', 'CLOUDVAULT_DB_URL',
    'CLOUDVAULT_DB_USERNAME', 'CLOUDVAULT_DB_PASSWORD', 'CLOUDVAULT_JWT_SECRET') {
    $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}

$launched = @()
try {
    $env:CLOUDVAULT_WITNESS_TOKEN = Get-CloudVaultSecret (Join-Path $witnessRoot 'service-token.dpapi') 'hex'
    $env:CLOUDVAULT_WITNESS_DB = Join-Path $witnessRoot 'ledger.sqlite'
    $env:CLOUDVAULT_WITNESS_URL = 'http://127.0.0.1:8787'
    $env:CLOUDVAULT_WITNESS_HOST = '127.0.0.1'
    $env:CLOUDVAULT_WITNESS_PORT = '8787'
    $env:CLOUDVAULT_WITNESS_ORIGINS = 'http://localhost:5173,http://127.0.0.1:5173'
    $env:VITE_CLOUDVAULT_WITNESS_URL = $env:CLOUDVAULT_WITNESS_URL
    $env:CLOUDVAULT_BACKEND_URL = 'http://127.0.0.1:8080'

    Remove-Item Env:CLOUDVAULT_DB_PASSWORD, Env:CLOUDVAULT_JWT_SECRET -ErrorAction SilentlyContinue
    $launched += Start-CloudVaultProcess witness $node 'witness/server.mjs' $project
    if ($Database -eq 'postgres') {
        $env:CLOUDVAULT_DB_URL = $dbUrl
        $env:CLOUDVAULT_DB_USERNAME = $dbUser
        $env:CLOUDVAULT_DB_PASSWORD = $dbPassword
    }
    $env:CLOUDVAULT_JWT_SECRET = if ($previous['CLOUDVAULT_JWT_SECRET']) {
        $previous['CLOUDVAULT_JWT_SECRET']
    } else {
        Get-CloudVaultSecret (Join-Path $runRoot 'jwt-signing-key.dpapi') 'base64'
    }

    $profile = if ($Database -eq 'postgres') { 'postgres' } else { 'default' }
    $javaArguments = '-jar "{0}" --spring.profiles.active={1}' -f $backendJar, $profile
    $launched += Start-CloudVaultProcess backend $java $javaArguments $state

    Remove-Item Env:CLOUDVAULT_WITNESS_TOKEN, Env:CLOUDVAULT_DB_PASSWORD, Env:CLOUDVAULT_JWT_SECRET -ErrorAction SilentlyContinue
    $launched += Start-CloudVaultProcess frontend $node 'node_modules/vite/bin/vite.js --host localhost --port 5173 --strictPort' (Join-Path $project 'frontend')
    Write-Output "CloudVault launching at http://localhost:5173 with $Database. Logs: $runRoot"
} catch {
    foreach ($process in $launched) {
        if (!$process.HasExited) { Stop-Process -Id $process.Id }
    }
    throw
} finally {
    foreach ($name in $previous.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process')
    }
}
