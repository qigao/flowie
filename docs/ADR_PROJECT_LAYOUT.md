# 项目结构与构建归属

## 背景与影响

本次整理同时覆盖源码模块和 CMake。重构前有两处 MED 结构问题（事实）：核心库直接编译
`server/cluster/cluster.c`；Broker 使用的 `flowie_connection` 在客户端目录定义。
这使目录归属与实际依赖方向不一致，修改客户端构建文件也会影响服务端传输实现。
Control 的应用源码、可执行入口与测试注册集中在一个 CMake 文件，测试源码目录与构建作用域也不一致。

## 方案比较与选择

| 方案 | 收益 | 代价 |
| --- | --- | --- |
| 只把根目录 client/server 移到 flowie | 改动路径较少 | 保留核心依赖应用源码、连接实现归属客户端的问题 |
| 按能力归属整理源码，并保留现有 target | 目录、源码所有权与构建入口一致 | 需要同步源码路径、测试夹具和安装头文件路径 |
| 同时重写运行时接口与依赖注入 | 可进一步调整运行时边界 | 改变生命周期及错误语义，超出本次目录整理范围 |

选择第二项。一方产品源码位于 `flowie/`，模块以 `include/`、`src/`、`tests/` 区分
模块头文件、实现和测试。`cluster`、`control`、`server` 的 `include/` 存放仓库内部
头文件，例如 `control_runtime.h`。头文件的可见性由 Slate 构建依赖和所属目标的
`install.headers` 映射决定。Core 私有安全声明使用 `security/security.h`，以保留 Windows
系统头文件 `security.h` 的搜索路径。
schema、parser、assets、templates 保留独立资源目录。

- `protocol` 负责 MQTT 编解码；`client` 使用协议与外部网络 SDK。
- `transport` 拥有共享连接、发送批次、CPU affinity、执行绑定及 I/O 策略。
  `flowie_connection` 和 `flowie_transport` 是构建内部 target。
- `core/src/cluster` 拥有无外部集群 SDK 依赖的基础契约。`cluster/include` 和 `cluster/src`
  分别存放可选 TurboRaft/CNet 扩展的内部头文件和实现。
- `server` 与 `control` 组装应用。各自的测试在本模块 `tests/module.json` 注册。
- `flowie/detail` 只保存共享的私有头文件，不形成新库；`tests/support` 只保存测试夹具。

根 `slate.json` 组装产品模块和上游 SDK 包。工具链归 `slates/Platforms.json`，
原生端口和需要手工描述的 SDK 入口归 `slates/Dependencies.json`，安装内容随各模块声明。

[Broker C++17 迁移设计](ADR_BROKER_CPP17.md)沿用现有 `flowie` 共享库和 C ABI，
从普通扇出与保留消息共用的投递批次入手。[迁移 TODO](BROKER_CPP17_TODO.md)记录实际进度。

## 状态、接口与兼容性

本次不改变业务算法、线程模型、状态所有者、资源生命周期或错误码。
standalone 协议事实仍由 repository 拥有，可选集群事实仍由 TurboRaft 提交状态拥有。
目录迁移没有运行时状态迁移步骤，也没有数据转换或外部副作用。

原生平台完整安装后的 Slate 包名为 `flowie_protocol`、`flowie_client` 和 `flowie`。消费者需要更新包导入声明。
MQTT 头文件和 Broker 的 `flowie.h` 安装到 `include/`，例如 `#include "mqtt_client.h"`。
其余公开头文件使用 `include/flowie/`，例如 `#include "flowie/security.h"`。
`flowie/execution.h` 由 transport 提供，由 core 导出。将头文件放入 `flowie/` 可避免 `security.h`
与 Windows SDK 的同名头文件冲突。SDK 发行版本见[根 README](../README.md#upstream-dependency-versions)。

LOW 兼容性影响（事实）：直接引用旧仓库源码路径的外部脚本需要更新路径。
直接包含旧版带 `flowie_` 前缀头文件的 SDK 消费者需改用 `flowie/` 下的对应头文件。
旧构建目录需要重新生成，生成器会重建源路径发生变化的对象。
不搬移数据库、配置、部署资源或构建缓存。保留原有 legacy supervisor 源码，未扩大其构建范围。

## 验证与回滚

当前验证使用完整 Slate 图、正式测试和安装步骤。
目录迁移时的 Windows LLVM-MinGW 集群回归覆盖 CNet peer、容量、关闭、快照恢复和相邻模块。
当前 CI 的平台及覆盖范围见[发布要求](RELEASE_GATE.md)。

回滚目录整理时，在独立构建目录使用迁移前修订对应的源码、构建清单和 CI 配置。
应保留同时存在的运行时修复，不能用重置整个工作区的方式撤销目录整理。

## Slate 构建与 SDK 迁移

Flowie 使用 Slate 0.1.26 和 Ninja 构建本地及 CI 配置。模块清单描述 re2c、Lemon、
主机 IDL 编译器和资源生成器的输入输出。Broker 从根清单生成版本头。
安装后的库由 `share/slate/<name>/pkg.json` 导出，其平台、ABI 和版本可在发布前核对。

CHttp 0.2.9 的组件包声明了对配套 Salts SDK 的依赖，Flowie 直接导入这些 `pkg.json`，
以及 SaltsBase、CMeta、CNet 和 Utils 的上游包。模块使用上游 target 名称。
TurboDB 0.1.18 的 `tedis` 以及 Windows、macOS 的 `turbo_orm` 直接导入上游
`pkg.json`。Linux 的 `turbo_orm` 同时把 `data_bind` 列入 `public.deps`，又把随包的
`libdata_bind.so` 列入 `public.libs`，与 SaltsUtils 的安装目标冲突。
Slate 0.1.26 禁止同一目标混用 SDK 导入和手写依赖。因此在
[依赖清单](../slates/Dependencies.json)保留 `turbo_orm` 作为公共依赖入口，仅 Linux
单独声明 ORM 的头文件、链接库和运行时依赖。由 SaltsUtils 的 `data_bind` 统一提供该库。
这要求升级时对照上游检查 Linux 声明。上游移除重复库路径后，恢复直接导入，
删除两个内部目标，复验原生与容器的 `runtime,dev` 安装及仓库测试。

TurboRaft 0.3.4 只为 `turboraft_headers` 发布 `pkg.json`，
Flowie 使用的五个 Raft 静态库仍由 `cluster` 的依赖清单声明。

[TurboDB 0.1.18 重发版](https://github.com/qigao/turbodb/releases/tag/v0.1.18)
对应提交 `e4b34079d732`。它与 [CHttp 0.2.9](https://github.com/qigao/chttp/releases/tag/v0.2.9)
都使用 CMeta 0.1.18、SaltsUtils 0.1.19、SaltsBase 0.1.17 和 CNet 0.1.31。
选择同一组依赖能让 ORM、控制服务与 HTTP 运行时共用配套的动态库。
发布资产重发时，恢复脚本以摘要前缀区分本地归档和安装目录，仍校验完整 SHA-256、
文件大小和安装回执。CHttp 和 TurboDB 的平台清单中记录的四个共享 SDK 归档摘要
必须与实际恢复的文件一致，防止同版本重发后混入不同构建。校验失败直接报错，旧安装保留供原构建使用。

根据[上游迁移指南](https://github.com/qigao/turbodb/blob/v0.1.18/orm/readme.md#unified-orm-abi)，
Core、Control 和驱动加载参数统一使用 `TURBODB_ABI_VERSION`。
连接前核对运行库报告的 ABI 与头文件、配置大小及版本。升级和回滚均在独立目录构建，
将应用、ORM 运行库与驱动作为一套替换，数据库格式保持不变。

Android 只交付 MQTT 客户端和协议库。仅筛选构建目标仍会让 Slate 在生成时解析服务端的
TurboDB、数据库驱动和宿主 IDL 工具，安装时还会引入未使用的共享库。因此在模块和
`slates/Dependencies.json` 的目标声明中限定原生平台，两个 Android 预设保留完整的客户端依赖图。
Re2c、Lemon 和 `lempar.c` 由同一版 vcpkg-cache 提供。Android 的 `libc++_shared.so`
使用 SaltsBase 随包版本，与 CHttp、CNet 和 SaltsUtils 统一来源，避免与本机 NDK 的副本冲突。
更换上游版本后核对两个 ABI 的安装清单、运行库依赖和 ELF 对齐。使用独立安装前缀，
需要回滚时切回原 SDK，避免旧版服务端文件残留。

## 客户端与服务端分包

旧的原生 SDK 将客户端工具、Broker 和数据库依赖一起交付。按产品重复构建会重复执行原生测试，
从完整安装目录手工删文件则可能漏掉私有运行库。CI 复用每个配置的完整构建和测试，
用 `slate install --targets` 分别安装到独立前缀。两包共享协议库和许可证，增加少量重复文件。
服务端的 `client_adapter.c` 需要客户端动态库，因此服务端保留该库，客户端头文件、导出包和工具只随客户端交付。
Android 仍只构建客户端。两个产品沿用同一版本和发布门槛，任一产品失败都阻止该版本发布。

下载脚本需把 `flowie-<version>-<profile>.tar` 和 `flowie-<version>-manifest.json` 的
`flowie-` 前缀换成 `flowie-client-` 或 `flowie-server-`。Slate 导入名和头文件路径保持不变。
使用新的安装前缀，避免与旧版文件混合。应用回滚时切回旧版完整 SDK 所在前缀。
源码构建回滚时，在独立构建目录使用对应修订的清单和工作流。
