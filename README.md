# Flowie

**MQTT server/client infrastructure built on the Salts ecosystem.**

Flowie owns MQTT protocol behavior, broker core state, sessions, subscriptions, retained messages, authentication boundaries, and the server/client lifecycle. It reuses Salts for networking/runtime semantics and CHTTP for HTTP/WebSocket transport integration instead of introducing a second systems runtime.

**Tags:** C11 · C++17 · MQTT · broker · pub-sub · WebSocket · TLS · networking · Salts · CHTTP

Windows builds include [Flowie Workbench](flowie/client/app/readme.md), an OpenWTL
desktop client for MQTT, HTTP/HTTPS, JSON-RPC, raw TCP and serial testing. Up to eight
independent tabs can share Collections and keep separate connections and histories.
Run `bin/flowie_mqtt_workbench.exe` from the native build
or normal installation directory. Its selected GUI dependency is recorded in `.env`.

See the [documentation index](docs/README.md) for guides, deployment and architecture decisions.

For an MQTT IoT gateway, **Domain Configuration** is the deployment YAML for authentication,
TLS and downstream connections. Operators use **Domain Packages** to upload, validate and activate
signed packages containing the Domain's ACL and RulesForge pipeline. The frontend acknowledges durable MQTT admission.
The backend runs RulesForge on queued messages as its first business-processing step and delivers the rule outputs to
the configured HTTPS processors. [IoT gateway deployment](deploy/server/README.md#iot-网关部署)

## Built on Salts

Flowie is intentionally layered on the shared Salts foundation:

Source builds use the SDK versions selected in `.env`. The release manifest
records the SDK versions used by each CI build. Chttp supplies the required App and shared JWT interfaces.

Flowie consumes the split `SaltsBase`, `CMeta`, `SaltsUtils` and `SaltsCNet`
packages. Core facilities use headers such as `<core/error.h>`,
`<threads/threads.h>` and `<memory/buffer.h>`; reflection and execution use
`<cmeta/...>` and `<cflow/...>`. Rebuild Flowie against one consistent SDK set
after upgrading these dependencies.

CNet accepts retained buffers for stream sends. Flowie's byte-oriented
send paths copy into an immutable `mem_buffer_t`, release their local reference
after admission, and let CNet retain the payload until terminal completion.
This preserves caller-buffer and mailbox reuse, including after a client
timeout, without changing Flowie's public send API. Existing packet limits and
bounded queues still govern admission; allocation failures return an error
(or stop the server progress owner before consuming its pending command).
Retained scatter/gather sends continue to use `cnet_send_slicev` directly.
Flowie's public ORM header also references CFlow type descriptors, so
the installed `flowie` package includes the required CMeta headers.

- **Salts CNet** provides TCP/TLS transport and explicit connection/session progress.
- **Salts Core / Coroutine / runtime primitives** provide common systems facilities.
- **SaltsUtils** provides JSON/YAML/command-line/LTV and related parser components used by broker/server features.
- **CHTTP** provides HTTP and WebSocket client/server infrastructure.
- **TurboDB ORM** provides database integration through the configured installed profile.
- The optional `cluster` preset uses TurboRaft 0.3.4 and Salts CNet.

Flowie does not push MQTT-specific state back into Salts. Dependency direction remains one-way.

## Ecosystem role

```text
Salts
  ├── salts-utils (including DataBind)
  └── salts-net
        ↓
      CHTTP
        ↓
      Flowie
        ↓
 downstream product / workflow adapters
```

Flowie is an **application/service infrastructure** layer. Higher-level products may consume Flowie through adapters, but Flowie's public API does not depend on those orchestration products.

## Ownership boundary

Flowie owns:

- MQTT wire protocol;
- broker core state;
- client/server behavior;
- sessions;
- subscriptions;
- retained messages;
- authentication boundaries;
- MQTT transport adaptation;
- optional broker clustering integration.

Flowie does **not** own:

- generic workflow execution;
- product-specific business graphs;
- upper-layer orchestration types;
- hidden alternate network runtimes.

A downstream workflow or product adapter performs the mapping from MQTT messages into its own business/event model.


### CMeta / RAII authority split

Flowie follows the ecosystem ownership contract tracked by [Salts #878](https://github.com/qigao/salts/issues/878) and [Flowie #57](https://github.com/qigao/flowie/issues/57):

```text
CMeta / generated producers
  = native managed-value lifecycle

CNet / CHTTP
  = transport + asynchronous connection/request lifetime

Flowie
  = MQTT broker/session/subscription/retained-message lifetime

Plugin (when used)
  = explicit outer module/provider lifetime
```

MQTT sessions, subscriptions, retained publications, connection shutdown, and in-flight CNet operations are domain/runtime lifetime and are not mechanically converted to lexical CMeta RAII. Conversely, reflected/generated native values must not introduce a Flowie-private `OWNED/SHARED/BORROWED` semantic vocabulary or cleanup registry.

## Dependency direction

```text
downstream product adapters (optional)
              ↓
          flowie
              ↓
 flowie_protocol + salts_cnet + chttp_client/server
```

The public Flowie API does not expose upper-layer orchestration types.

## 源码与构建布局

| 路径 | 职责 |
| --- | --- |
| `flowie/protocol/` | MQTT 编解码与报文视图 |
| `flowie/transport/` | 连接、发送批次、执行绑定与 I/O 策略 |
| `flowie/client/` | 客户端 SDK 与客户端测试 |
| `flowie/core/` | Broker、会话、协议存储与基础集群契约 |
| `flowie/cluster/` | 可选 TurboRaft/CNet 集群扩展 |
| `flowie/server/` | 服务端入口、配置与运行时组装 |
| `flowie/control/` | 控制面源码、schema、解析器与界面资源 |
| `flowie/detail/` | 不安装的跨模块内部头文件 |
| `tests/support/` | 跨模块复用的测试夹具 |
| `slates/` | 工具链、SDK 依赖、生成脚本及 CI 恢复入口 |

各模块在 `module.json` 中声明目标并引入测试。根 `slate.json` 选择平台、预设和发布版本。

## Build and test

Flowie uses Slate 0.1.26, Ninja, pkgconf and Python 3.12. Copy `.env.example` to `.env`, select a clean checkout of the pinned vcpkg-cache tag and set a writable shared dependency directory. SDK restoration uses an authenticated GitHub CLI and a parent-process `GH_TOKEN` or `GITHUB_TOKEN`. [Slate release](https://github.com/qigao/slates-build/releases/tag/v0.1.26)

```powershell
slate exec prepare-shared
slate exec restore-sdks -- --rid windows-x64 --profile windows-llvm-mingw-x64
slate doctor --preset windows-llvm-mingw-x64
slate build --preset windows-llvm-mingw-x64 --build-dir build/windows
slate test --preset windows-llvm-mingw-x64 --build-dir build/windows
slate install --preset windows-llvm-mingw-x64 --build-dir build/windows --components runtime,dev --prefix build/flowie-sdk
```

Native profiles build the broker, client, protocol library, command-line programs and tests, including the MQTT soak suite. Windows includes the MQTT Workbench. Use `slate test --preset tests --list` to inspect test names and `slate test --preset soak --label mqtt-soak` to run the soak suite by itself. The `benchmark`, `mqtt-live`, `fixed-interop`, `postgres-live` and `fuzz` presets enable the corresponding suites. The fixed-broker suite reads the endpoint, capabilities and CA path from `.env`.

SDK restoration selects build settings and release versions from the repository `.env`. Slate builds resolve declared keys from the parent environment first, then `.env`. Python verifies upstream release and CI identities and exports resolved SDK roots and non-sensitive build settings in `build/native-sdk-environment.json`. Slate handles archive hashing and extraction and packages the installed release SDK in CI.

Use `slate build --preset release --target flowie_client` to build just the client and its dependencies. The standalone broker target is `flowie_server` and the control service target is `flowie-control`.

## Upstream dependency versions

The [environment template](.env.example) pins [CHttp 0.2.9](https://github.com/qigao/chttp/releases/tag/v0.2.9) and [TurboDB 0.1.18](https://github.com/qigao/turbodb/releases/tag/v0.1.18) with their common SaltsBase 0.1.17, CMeta 0.1.18, SaltsCNet 0.1.31, SaltsUtils 0.1.19 and vcpkg-cache 0.1.9. Windows OpenWTL is pinned by version and SHA-256.

Use the reissued TurboDB 0.1.18 SDK from commit `e4b34079d732`. Rebuild Flowie and deploy the matching ORM core and driver plugins together. Restore selects separate archive and SDK paths by release digest, so earlier artifacts with the same version can remain on disk. Use a fresh build directory and installation prefix when changing SDKs. See the [ABI migration notes](docs/ADR_PROJECT_LAYOUT.md#slate-构建与-sdk-迁移).

The shared restore resolves the vcpkg release lock and stages the host Re2c and Lemon packages from the same [vcpkg-cache release](https://github.com/qigao/vcpkg-cache/releases/tag/v0.1.9), including the matching Lemon template. SDK restoration checks release identities, platform, size and SHA-256 before updating the selected roots in `.env`. Restore each compiler and triplet into its own SDK roots. The optional `cluster` preset requires TurboRaft 0.3.4 for the selected toolchain. Its Windows LLVM-MinGW restore helper requires an update for CNet 0.1.31. [Cluster build constraints](docs/FEATURE_TURBORAFT_CNET_CONTROL_PLANE.md#building-the-windows-llvm-mingw-sdk)

CI retains eleven profiles. Use the profile name as the Slate preset. Native profiles run the registered tests. Android checks the installed ELF architecture and 16 KiB load alignment.

Windows LLVM-MinGW x64 also qualifies signed releases using [RulesForge 0.2.0](https://github.com/qigao/RulesForge/releases/tag/v0.2.0). To run this optional check, append `--rulesforge-live-version 0.2.0` to the restore command above, matching `RULESFORGE_LIVE_VERSION` in `.env`. Follow the [native CI workflow](.github/workflows/native-sdk-pipeline.yml) to select the worker and Toad plugin from the same SDK and run `rulesforge-live` after the native tests.

| Target | Release profiles |
| --- | --- |
| Windows x64 and ARM64 | `windows-llvm-mingw-{x64,arm64}`, `windows-msvc-{x64,arm64}` |
| Linux x64 and ARM64 | `linux-clang-{x64,arm64}`, `linux-gcc-{x64,arm64}` |
| macOS ARM64 | `macos-clang-arm64` |
| Android | `android-x64` (RID `android-x86_64`), `android-arm64` (RID `android-arm64-v8a`) |

Android builds only the MQTT client and its dependencies. The SDK exports `flowie_client` and `flowie_protocol`. It requires neither TurboDB nor the host IDL compiler. Set `ANDROID_NDK_HOME` to the NDK root, `ANDROID_NDK_TOOLCHAIN_DIR` to its `toolchains/llvm/prebuilt/<host>` directory and `VCPKG_TARGET_TRIPLET` to `arm64-android` or `x64-android`. Use a separate installation prefix for each ABI.

```sh
slate exec prepare-shared
slate exec restore-sdks -- --rid android-arm64-v8a --profile android-arm64
slate build --preset android-arm64 --build-dir build/android-arm64
slate install --preset android-arm64 --build-dir build/android-arm64 --components runtime,dev --prefix build/android-arm64/stage
```

The pinned SDKs cover all nine native profiles and both Android client profiles. Android uses CHttp without TurboDB. Publication requires the complete eleven-profile matrix.

## HTTP and WebSocket integration

HTTP/WebSocket support comes from the standalone [CHTTP](https://github.com/qigao/chttp) SDK:

- outbound HTTP and WebSocket client code links `chttp_client`;
- HTTP and WebSocket listeners link `chttp_app`; Controller actions and ordered
  WebSocket events run on its bounded workers;
- JWT/JWKS authentication links the shared static `chttp_jwt` target and public
  `<cjwt/cjwt.h>` header, without a second local cjwt/provider copy;
- TCP/TLS transport remains owned by Salts CNet.

See [the App migration decision](docs/ADR_CHTTP_APP_INTEGRATION.md) for lifetime, quotas and validation.

This lets MQTT-over-WebSocket share the same explicit transport, lifecycle, and error semantics as the rest of the Salts ecosystem.

## Parser and utility integration

JSON, YAML, command-line, LTV, and related parser capabilities come from the installed [SaltsUtils](https://github.com/qigao/salts-utils) SDK.

These are independent component dependencies, not evidence that Flowie owns a parser runtime.

## Run the standalone broker

Configure a signed Domain, its FIFO, and RulesForge with the
[gateway example](deploy/server/iot-gateway.yml.example). Pass the deployment YAML to the server.

```powershell
flowie_server --config C:/flowie/iot-gateway.yml --profile flowie
```

TLS/WSS certificate configuration uses:

```text
SALTS_TLS_CERT_FILE
SALTS_TLS_KEY_FILE
```

Validate startup configuration without listening:

```powershell
flowie_server --check --config C:/flowie/iot-gateway.yml --protocol-store-driver sqlite --protocol-store-options '{"filename":":memory:"}'
```

TLS listeners can opt into multiple fixed CNet owners with `network_workers: 4` in the endpoint adapter's YAML `config`. Zero or one keeps
the single-owner default. `network_command_bytes` (`--network-command-bytes`) is
an aggregate mailbox budget, divided across owners; each partition must fit one
maximum-sized packet. The default 16 MiB budget supports four owners with the
default 1 MiB packet limit. MQTT session/topic state stays on its existing executor
shard. See [network ownership and shutdown](docs/ARCHITECTURE.md#tcptls-network-owners)
for capacity, ABI, flowie/transport, and lifecycle constraints.

Connection placement accepts `--network-policy round-robin` (default) or
`--network-policy least-connections`, counting live connections and pending
handoffs. Optional `--network-cpus 2,4` binds two owners to those logical CPUs;
the list must contain one CPU per owner. Omit it to keep OS scheduling. YAML uses:

```yaml
network_workers: 2
network_policy: least-connections
network_cpus: [2, 4]
```

These keys belong inside the endpoint adapter's `config`. With `--config`, YAML
provides endpoint tuning; the CLI tuning flags do not override it. CPU IDs are
OS logical IDs on Linux/Android, and `group * 64 + processor` on Windows. Binding
is applied before network progress; unavailable CPUs fail startup. Other platforms
reject explicit binding. UDP/KCP remain single-owner. WS/WSS accepts owner counts
and round-robin/least-connections placement through CHttp, with one aggregate
Flowie wrapper mailbox; explicit CPU binding remains unsupported for WS/WSS.
No throughput improvement is claimed without measurement.

The C API copies the same settings during `flowie_endpoint_core_create`:

```c
flowie_endpoint_config_t config = FLOWIE_ENDPOINT_CONFIG_INIT;
config.host = "127.0.0.1";
config.port = 1883;
config.network_workers = 2;
config.network_policy = FLOWIE_NETWORK_LEAST_CONNECTIONS;
config.network_cpu_count = 2;
config.network_cpus[0] = 2;
config.network_cpus[1] = 4;
```

Unknown policies or CPU-list length mismatches return `SALTS_EINVAL` at creation.
Explicit CPU binding occurs at `flowie_endpoint_core_start`; check its result
before accepting the endpoint as running. Rebuild C API consumers for the expanded
configuration struct; existing zero-initialized settings preserve the defaults.

## CNet connection management and Server composition

TCP/TLS owners use the Manager API in Salts CNet for bounded attachment reservation,
adoption and retirement. Each owner initializes, advances and destroys its
manager on its worker thread. CNet owns flowie/transport terminal callbacks; peer
storage is reused only by the manager recycle callback after callbacks return.
MQTT context and retained send ownership remain with their existing owners.

The multi-owner listener reserves a generation-checked `cnet_handoff` ticket
before accepting. Publication moves the socket to its final owner's bounded
inbox. On failure the listener closes the socket and releases the ticket;
on success ownership transfers even if wake fails. Tickets remain charged
through peer recycling. Round-robin and least-connections placement use the
handoff snapshot as the single source of pending plus active occupancy.

Shutdown seals inboxes before owners drain queued sockets and stop CNet.
Managers recycle records and are destroyed on their worker threads. Stop joins
owners and the listener (including final wake) before destroy frees inboxes and
clients. Timeout ownership, stale public handles, MQTT semantics, UDP/KCP and
CHTTP WebSocket flowie/protocol ownership are preserved.

The standalone Server uses the split SDK set described above and GmSSL for TLS.
It composes Security, Repository and Endpoint through CMeta ACE and uses
Interceptors for HTTP Auth/ACL request admission and cleanup. `--check` assembles the same graph without opening the
listener. Startup failure rolls back before publication; shutdown releases the
Endpoint before its dependencies. WS/WSS placement remains owned by CHttp.
See [the ACE/CNet decision](docs/ADR_ACE_CNET_23_SERVER_CLIENT.md) for ownership,
validation and rollback boundaries. No performance gain is claimed.

## Consume the installed SDK

Each `v<version>` release has separate client and server downloads. Pick the archive for your profile and verify it against the release's `SHA256SUMS` or the corresponding `flowie-<product>-<version>-manifest.json`.

| Archive | Slate exports | Programs |
| --- | --- | --- |
| `flowie-client-<version>-<profile>.tar` | `flowie_client`, `flowie_protocol` | MQTT publisher on native platforms and Workbench on Windows |
| `flowie-server-<version>-<profile>.tar` | `flowie`, `flowie_protocol` | `flowie_server`, `flowie-control`, `flowie-control-data` |

Android provides only the client SDK. The server includes the client shared library for the broker's internal adapter. Keep it with the server runtime.

Extract each archive into a separate, empty prefix. A full native `slate install` without a target filter still installs both SDKs. Set `FLOWIE_ROOT` to the chosen prefix and import the package used by the application in the consuming project's `slate.json`.

```json
{
  "env": ["FLOWIE_ROOT"],
  "libraries": ["${envPath:FLOWIE_ROOT}/share/slate/flowie_client/pkg.json"]
}
```

Declare `flowie_client` in the application module's `private.deps` and include `mqtt_client.h`. For a broker application, use the server prefix, replace `flowie_client` with `flowie` in both declarations and include `flowie.h`. Both SDKs install `mqtt_protocol.h` under `include/`. Other public Flowie headers use `include/flowie/`.

## Design principles

- **Single systems foundation.** Reuse Salts networking/runtime semantics instead of embedding a second event loop.
- **Protocol ownership stays local.** MQTT semantics belong to Flowie, not Salts.
- **Upper-layer independence.** Flowie does not depend on workflow/business products.
- **Explicit package boundaries.** CHTTP, SaltsUtils, and TurboDB are consumed through installed public packages.
- **Fail fast.** Missing dependencies do not trigger hidden fallback implementations.
- **Explicit lifecycle.** Connection/session ownership and shutdown remain visible to the caller/runtime owner.

## Relationship to TurboFlow

TurboFlow may consume Flowie through an adapter, but the two repositories own different concerns:

```text
Flowie
  MQTT protocol, broker state, sessions, subscriptions

TurboFlow
  graph/workflow/business execution and provider orchestration
```

MQTT receive can be modeled as a Source and MQTT send as a Sink in an upper-layer graph, but MQTT is not TurboFlow's internal data model.

---

**Salts provides the systems runtime. CHTTP provides HTTP/WebSocket infrastructure. Flowie provides MQTT semantics.**
