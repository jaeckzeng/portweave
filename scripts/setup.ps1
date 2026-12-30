$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    rustup component add rustfmt clippy
    if ($LASTEXITCODE) { throw 'Rust components unavailable' }
    cargo build --workspace --locked
    if ($LASTEXITCODE) { throw 'Build failed' }
    cargo test --workspace --locked
    if ($LASTEXITCODE) { throw 'Tests failed' }
} finally { Pop-Location }
