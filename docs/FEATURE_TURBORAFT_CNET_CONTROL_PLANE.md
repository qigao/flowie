# TurboRaft + CNet server/cluster runtime

## Scope

Flowie server/cluster mode uses TurboRaft as the single durable owner for replicated data and the Raft
log. CNet transports peer messages; TurboRaft DataStream transfers bounded payload data. Neither
component introduces a second ORM, Redis, PostgreSQL or FlowStore fact source.

## Runtime path

```text
client mutation
  -> Flowie server/cluster proposal
  -> TurboRaft::Service log replication
  -> committed entry
  -> Flowie state machine
  -> in-memory owner/publish projections

large publish payload
  -> TurboRaft::DataStream quorum transfer
  -> committed descriptor in the Raft log
  -> state-machine apply callback
```

`TurboRaft::CNet` carries Raft peer messages. `TurboRaft::WalStorage` stores term/vote, log
entries and snapshots. Snapshot callbacks serialize and restore the complete state-machine data at
the committed snapshot index. Recovery never consults another database.

## Durability contract

- Accepted flowie/transport bytes are not durable by themselves.
- Data is durable only when the DataStream durability condition is met and its descriptor is
  committed through Raft.
- A mutation becomes visible only from the state-machine apply callback.
- Snapshot storage and remaining-log replay reconstruct the same state in index order.
- Corrupt or unsupported data fails fast; there is no backend fallback.

## Bounds

Peer queues, inbound/outbound streams, event bytes, log entries and snapshot bytes all have explicit
configuration limits. Capacity exhaustion is returned to the caller and cannot be converted into a
best-effort local enqueue.

## Building the Windows LLVM-MinGW SDK

TurboRaft v0.3.4 publishes four binary profiles. Its [Windows source build helper](https://github.com/qigao/turboraft/blob/v0.3.4/.github/ci/restore-salts.py) reads `cache_version` from the CNet release and SDK manifests. CNet 0.1.30 records the producer's infrastructure commit in `cache_source`. The Windows LLVM-MinGW cluster build needs a TurboRaft helper that validates that commit before it can use Flowie's updated SDK set.

The commands below apply to the previous CHttp 0.2.3 and CNet 0.1.29 combination only. Keep those SDKs in a separate build directory. Start in the matching Flowie checkout after its SDK restore, using PowerShell 7.3 or later. [Upstream release](https://github.com/qigao/turboraft/releases/tag/v0.3.4) · [Flowie build instructions](../README.md#build-and-test)

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$src = Join-Path $PWD 'build/dependencies/turboraft-0.3.4-source'
$dest = Join-Path $PWD 'build/dependencies/turboraft-0.3.4-chttp-0.2.3-windows-llvm-mingw-x64'
git clone --branch v0.3.4 --depth 1 https://github.com/qigao/turboraft.git $src
if ((git -C $src rev-parse HEAD) -ne '37567f4f94c6bc6c7b3732d3ecff7f06dab29188') {
    throw 'TurboRaft checkout differs from the verified v0.3.4 source'
}

$sdk = Get-Content build/native-sdk-environment.json -Raw | ConvertFrom-Json -AsHashtable
$keys = 'VCPKG_CACHE_VERSION','VCPKG_CACHE_REPOSITORY_ROOT','VCPKG_INSTALLED_DIR',
        'LLVM_MINGW_ROOT','LEMON_ROOT','SALTS_BASE_VERSION','CMETA_VERSION',
        'SALTS_UTILS_VERSION','SALTS_CNET_VERSION','CHTTP_ROOT','CHTTP_VERSION',
        'TURBODB_ROOT','TURBODB_VERSION'
foreach ($key in $keys) {
    [Environment]::SetEnvironmentVariable($key, $sdk[$key], 'Process')
}
$env:TURBORAFT_RE2C_ROOT = $sdk.RE2C_ROOT
$env:TURBORAFT_LLVM_AR = Join-Path $sdk.LLVM_MINGW_ROOT 'bin/llvm-ar.exe'
$savedGithubEnv = $env:GITHUB_ENV
$receipts = Join-Path $PWD ('build/' + [IO.Path]::GetRandomFileName())
Push-Location $src
try {
    $env:GITHUB_ENV = $receipts
    python -B .github/ci/restore-salts.py windows-llvm-mingw-x64 windows-x64
    foreach ($line in Get-Content -LiteralPath $env:GITHUB_ENV) {
        $key, $value = $line -split '=', 2
        [Environment]::SetEnvironmentVariable($key, $value, 'Process')
    }
    slate install --preset release --compiler llvm-mingw --components runtime,dev --prefix $dest
} finally {
    Pop-Location
    [Environment]::SetEnvironmentVariable('GITHUB_ENV', $savedGithubEnv, 'Process')
    if (Test-Path -LiteralPath $receipts) { Remove-Item -LiteralPath $receipts }
    foreach ($key in 'SALTS_BASE_ROOT','CMETA_ROOT','SALTS_CNET_ROOT','SALTS_UTILS_ROOT') {
        [Environment]::SetEnvironmentVariable($key, $sdk[$key], 'Process')
    }
}

$env:TURBORAFT_ROOT = $dest
$env:TURBORAFT_VERSION = '0.3.4'
slate build --preset cluster --build-dir build/migration-cluster
slate test --preset cluster --build-dir build/migration-cluster
```

For later sessions set `TURBORAFT_ROOT` in Flowie's local `.env` to the verified installation prefix. It keeps its own versioned directory alongside other SDK builds.

## Verification

Relevant Slate targets cover Raft SQLite recovery, snapshot restoration, CNet peer runtime,
DataStream ingress/egress/quorum behavior, owner projection, state-machine dispatch and generation
lifecycle.
