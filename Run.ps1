[CmdletBinding()]
param(
    [ValidateSet("demo", "serve", "production", "test", "key")]
    [string]$Mode = "demo",
    [ValidateRange(1, 65535)]
    [int]$Port = 8741,
    [string]$Tenant = "acme",
    [switch]$Postgres
)
$ErrorActionPreference = "Stop"
Push-Location -LiteralPath $PSScriptRoot
try {
    $options = @("--locked", "--offline")
    if ($Postgres -or $Mode -eq "production") { $options += @("--features", "postgres") }
    if ($Mode -eq "test") {
        cargo test @options
        if ($LASTEXITCODE -ne 0) { throw "Rust tests failed" }
    }
    cargo build --release @options
    if ($LASTEXITCODE -ne 0) { throw "Rust build failed" }
    $binary = Join-Path $PSScriptRoot "target\release\agenttrust.exe"
    switch ($Mode) {
        "test" { python -m unittest discover -s tests -v }
        "key" { & $binary --new-key $Tenant }
        "serve" { & $binary --port $Port }
        "production" { & $binary --production --port $Port }
        "demo" { & $binary --demo --port $Port }
    }
    if ($LASTEXITCODE -ne 0) { throw "AgentTrust command failed" }
} finally {
    Pop-Location
}
