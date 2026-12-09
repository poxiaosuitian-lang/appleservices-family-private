param(
    [string]$EnvironmentFile = 'D:\appleservices-deps\environment.ps1',
    [string]$Compiler = $env:APPLESERVICES_RACE_CC,
    [string[]]$Packages = @('./...'),
    [string]$UnicornLibrary
)

$ErrorActionPreference = 'Stop'
$taskLocation = Get-Location
$taskEnvironment = [Environment]::GetEnvironmentVariables('Process')

try {
    # Resolve caller-supplied paths before switching into the repository.
    if ($UnicornLibrary) {
        $UnicornLibrary = (Resolve-Path -LiteralPath $UnicornLibrary).Path
    }
    if ($Compiler) {
        $Compiler = (Get-Command -Name $Compiler -CommandType Application -ErrorAction Stop).Source
    }
    if (Test-Path -LiteralPath $EnvironmentFile -PathType Leaf) {
        . $EnvironmentFile
    }
    if (-not $Compiler) {
        if ($env:CC) { $Compiler = $env:CC }
        else { $Compiler = (Get-Command gcc -CommandType Application -ErrorAction Stop).Source }
    }
    $Compiler = (Get-Command -Name $Compiler -CommandType Application -ErrorAction Stop).Source
    $taskSyncLibrary = & $Compiler --print-file-name libsynchronization.a
    if ($LASTEXITCODE -ne 0 -or -not $taskSyncLibrary -or -not (Test-Path -LiteralPath $taskSyncLibrary -PathType Leaf)) {
        throw 'The compiler lacks MinGW-w64 8+ runtime libraries. Use -Compiler to select a compatible gcc.exe: https://go.dev/doc/articles/race_detector#Requirements'
    }
    $env:CC = $Compiler
    $env:CGO_ENABLED = '1'
    $env:GOMAXPROCS = '2'
    $env:PATH = (Split-Path -Parent $Compiler) + ';' + $env:PATH
    if ($UnicornLibrary) { $env:APPLESERVICES_TEST_UNICORN_DLL = $UnicornLibrary }
    Set-Location -LiteralPath (Join-Path $PSScriptRoot '..')
    & go test -race -p 1 @Packages
    if ($LASTEXITCODE -ne 0) {
        throw "Race tests failed (exit $LASTEXITCODE)."
    }
} finally {
    Set-Location -LiteralPath $taskLocation.Path
    foreach ($taskName in [Environment]::GetEnvironmentVariables('Process').Keys) {
        if (-not $taskEnvironment.Contains($taskName)) {
            Remove-Item -LiteralPath "Env:\$taskName"
        }
    }
    foreach ($taskName in $taskEnvironment.Keys) {
        [Environment]::SetEnvironmentVariable($taskName, $taskEnvironment[$taskName], 'Process')
    }
}
