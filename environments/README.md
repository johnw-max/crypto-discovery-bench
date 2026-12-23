# Running local institution environments · 本地模拟机构运行

[English overview](../README.md) · [中文总览](../README.zh-CN.md) · [Institution directory / 机构目录](../DIRECTORY.md)

The 32 fictional institutions provide two rounds of locally runnable business systems. In the first round, inspect cryptographic assets and their relationships to business operations. In the second, compare the new observations with those already collected. Run each institution on a Windows host; its processes have separate working directories and loopback addresses. For independently networked roles, see the [Linux container guide](../containers/README.md).

32 家虚构机构均提供两轮可在本机运行的业务系统。第一轮用于观察密码资产及其与业务操作的关系，第二轮用于比较新的采集结果。机构的模拟进程在同一台 Windows 主机上运行，各自使用独立工作目录和回环地址。如需在独立容器网络中观察各角色，请参阅 [Linux 容器指南](../containers/README.md)。

## 1. Run an institution · 运行一家机构

Run the following from the repository root, preferably from a short checkout path. The reference toolchain is Windows x64, Python 3.14, Node.js 24.19, OpenSSL 3.5.7, Go 1.26.8 and Zig 0.14.1. The launcher requires Python's isolated mode (`-I`) and disables bytecode generation (`-B`). Use `-X utf8` for consistent encoding. Go and Zig executables must match the pinned SHA-256 digests in [build_local.py](build_local.py); a matching version number alone is insufficient. Put the tools on `PATH` or specify trusted executable paths with `--go`, `--node`, `--zig` and `--openssl`. No tools or dependencies are downloaded.

以下命令在仓库根目录执行，建议使用较短的检出路径。参考工具链为 Windows x64、Python 3.14、Node.js 24.19、OpenSSL 3.5.7、Go 1.26.8 和 Zig 0.14.1。启动器要求 Python 使用隔离模式（`-I`）且不生成字节码（`-B`）；建议使用 `-X utf8` 保持编码一致。Go、Zig 可执行文件的 SHA-256 必须符合 [build_local.py](build_local.py) 中指定的摘要，仅版本号相同还不够。将工具加入 `PATH`，或通过 `--go`、`--node`、`--zig` 和 `--openssl` 指定可信安装路径。启动器不会下载工具或依赖。

```powershell
python -I -B -X utf8 environments/launch.py list
python -I -B -X utf8 environments/launch.py accept C02 --out ../document-run
python -I -B -X utf8 environments/launch.py verify C02 --out ../document-run
```

| Command / 命令 | Purpose / 用途 |
| --- | --- |
| `list` | Verify packaged files and list institutions. 核验源包并列出机构。 |
| `accept` | Build, run both rounds, stop services and verify saved evidence. 构建、运行两轮、停止服务并核验保存的证据。 |
| `verify` | Recheck completed local records offline. 离线复核已完成的运行记录。 |
| `start` | Keep each round available for independent collection. 在每轮保留现场，供独立采集。 |

For each new run use a fresh output location outside the checkout. The launcher creates a child directory named for the institution, which must not already exist. To run in batches, use the following commands. `--jobs` accepts values 1–4 (default 2); reduce concurrency if local resources are constrained.

每次新运行都使用仓库外的输出目录。启动器为机构创建相应的子目录，该子目录必须尚不存在。批量运行可使用以下命令。`--jobs` 支持 1–4（默认为 2）；本机资源不足时应降低并发。

```powershell
python -I -B -X utf8 environments/launch.py accept all --jobs 2 --out ../all-runs
python -I -B -X utf8 environments/launch.py verify all --out ../all-runs
```

## 2. Collect independently · 独立采集

For live collection, start a separate run of the chosen institution:

需要现场采集时，单独启动所选机构：

```powershell
python -I -B -X utf8 environments/launch.py start C02 --out ../document-live
```

At `READY`, inspect only the approved files and loopback endpoints for that round. Preserve each service name (SNI) in `scope.json`, including when multiple names use the same address and port. After the first round's collection and interviews, enter `next`; after the second, enter `reset`. Entering `reset` in the first round stops the exercise and leaves partial evidence, not a completed run ready for verification. Keep interrupted outputs separately.

看到 `READY` 后，仅观察当轮获准的文件和回环端点。即使多个服务名共用同一地址和端口，仍应按 `scope.json` 中的服务名（SNI）分别采集。第一轮采集及访谈结束后输入 `next`，第二轮结束后输入 `reset`。第一轮提前输入 `reset` 会终止演练、仅保留部分证据，不能作为完整的待核验记录。中断结果需单独保管。

Do not execute discovered binaries, concurrently modify an output directory, or probe addresses found only in an inventory, comment or historical configuration. Run only the programs built from trusted source for the exercise. Do not give the collector the entire run directory or orchestration source. See the [observation guidance](../DIRECTORY.md) for how to separate the collector's authorized scope from organizer evidence.

不要执行采集目录中的二进制文件、并发修改同一输出目录，也不要自动探测仅出现在登记表、注释或历史配置中的地址。只运行本次演练从可信源码构建的程序，不向采集器提供完整运行目录或编排源码。关于采集范围与组织者证据的区分，请参阅[观察说明](../DIRECTORY.md)。

## 3. Materials and where to find them · 材料及其位置

Paths below are relative to the institution's output directory.

以下路径均以机构的输出子目录为起点。

| Material / 材料 | Where / 位置 | What it supports / 用途 |
| --- | --- | --- |
| Registration and inventories / 登记与清单 | `inventory/` | Business systems, names, simulated hardware and collection directories. 业务系统、名称、模拟硬件及采集目录。 |
| Application and build materials / 应用及构建材料 | `repos/`, `build.json` | Source code, application roles and compiler provenance. 源码、应用角色和编译器来源。 |
| File and certificate observations / 文件与证书 | `round-N/nodes/`, `round-N/volumes.json` | Selected files, configuration, certificate chains, trust material and retained volumes. 当轮选定文件、配置、证书链、信任材料及留存卷。 |
| Software artifacts / 软件制品 | `round-N/software/` | Local executables and, where provided, static releases for other platforms. 本机程序及部分异平台静态交付件。 |
| Endpoint scope / 端点范围 | `round-N/scope.json` | Round, selected targets, host processes, addresses, SNI and certificate identity. 轮次、选定目标、主机进程、地址、SNI 和证书身份。 |
| Business interviews / 业务访谈 | `round-N/interviews.json` | Information to release after collection for the corresponding round. 当轮采集后提供的业务信息。 |
| Organizer evidence / 组织者证据 | `operations/`, `round-N/exchange/`, `round-N/technical/`, `round-N/transactions/` | Delivery, signed records, local processing and verification receipts. 交接、签名记录、本地处理及核验回执。 |

The organizer determines which registration, repository and file materials are available in each round. Use `volumes.json` to distinguish selected volumes from retained files. A retained file may no longer be in use; an uncollected item may still be active.

组织者决定每轮提供哪些登记、源码和文件材料。`volumes.json` 区分当轮选定的卷与留存文件。某个留存文件可能已不再使用，而未采集的资源也可能仍在运行。

Where provided, the nginx files describe routing configuration for a simulated proxy. The live local TLS proxy handles requests to fixed destinations; an nginx daemon is not started. The exercise's service names are not registered in system DNS. File handoffs remain distinct from online endpoints, and SSH key files are provided for identity comparison, not remote login.

场景中提供的 nginx 文件用于表达模拟代理的路由配置，实际请求由本地 TLS 代理转发至固定目的地，不启动 nginx 守护进程。演练服务名也不注册到系统 DNS。文件交接与在线端点是不同业务通道；SSH 密钥文件用于身份比对，不提供 SSH 登录。

## 4. Cryptographic evidence and business relationships · 密码证据与业务关系

### Source, runtime and certificates · 源码、运行与证书

Source references, compiled artifacts, linked libraries, process receipts, file contents and an observed TLS handshake answer different questions. A successful build or inventory digest does not establish every runtime call. Compare exact certificate bytes, SPKI public-key identity, the observed leaf and issuer chain; shared names or keys alone do not establish shared business use or a hard migration dependency.

源码引用、编译制品、库链接、进程回执、文件内容和现场 TLS 握手分别支持不同的判断。构建成功或资产清单摘要不能证明每条执行路径都发生过。结合证书原始字节、SPKI 公钥身份、现场叶证书和签发链进行比较；仅凭名称或公钥相同，不能认定业务用途相同或存在必须同步迁移的依赖。

### Signed business handoffs · 有签名的业务交接

Each institution has a publisher and receiver, eight independent Node.js processing steps, and shared components in 13 deployed repository directories. The Go indexer, TypeScript verifier and, where applicable, native C program provide additional evidence. The corresponding `services/graph.json` describes the processing relationships. A declared top-level input does not imply every nested field participates in a particular decision.

每家机构设有发布与接收两种角色、八个独立的 Node.js 处理步骤及共享部件，共 13 个部署仓目录；Go 索引程序、TypeScript 复核程序及适用场景中的 C 本机程序提供进一步的证据。对应的 `services/graph.json` 描述处理关系。声明某个顶层输入，并不表示其下每个字段都参与具体判断。

The organizer can compare signed input and result records in `transactions/` with processing and dependency receipts in `technical/services.json`. Verification binds the signed input, parent references and result to the round. A successful transfer is not itself a business decision: for example, validating a signed return record is different from proving that money was refunded. Recalculate processing from the trusted source using the [evidence review guide](../review/README.md).

组织者可以将 `transactions/` 中的签名输入与结果记录，同 `technical/services.json` 中的处理及依赖回执对照。核验会将签名输入、上游引用和结果与当轮记录绑定。成功交付本身不意味着完成业务决策，例如核验售后签名记录与证明实际退款属于不同环节。可使用[证据复核指南](../review/README.md)从可信源码复算处理结果。

The index and native processing trace records show selected process identities, input/output digests, execution and exit details. Archive and dynamic-library checks are recorded separately in `technical/readback.json`. An index signature covers the index bytes; `operation.json` and `operation.sig` also bind the corresponding delivery and processing evidence. Where a route is reloaded, compare the live path before and after reloading using the same request, rather than inferring the path from a disk configuration alone.

索引和本机处理记录包含选定的进程身份、输入输出摘要、调用和退出信息；档案核验及动态库处理另记于 `technical/readback.json`。索引签章覆盖索引字节，`operation.json` 与 `operation.sig` 还绑定对应的交接和处理证据。出现路由重载时，应比较同一请求在重载前后的现场路径，而非仅根据磁盘配置推断路径。

### Read-only archive services · 只读档案服务

Each institution also exposes two read-only archive services that present copies of relevant business fields from the original publishing and reception records. Node.js issues the archive material and Go checks its signed context; the archive exercise includes separate signing and encryption operations. Observe each service name and its certificate identity independently. Read-only archive access does not turn the original file-based business handoff into an online one.

每家机构还提供两个只读档案服务，展示发布及接收记录中相关业务字段的副本。Node.js 生成档案材料，Go 核验其签名上下文；相关材料涉及分别进行的签名和加密操作。应分别观察每个服务名及其证书身份，只读档案访问不会将原有文件交接变成在线业务交接。

Hardware inventories are simulated and contain no real device key material. Cryptographic keys used at runtime belong to the local synthetic exercise. Do not infer hardware execution from a key inventory, or infer runtime execution solely from the presence of an executable or a shared library.

硬件清单均为模拟记录，不包含真实设备密钥材料。运行中使用的密码密钥仅属于本地合成演练。不能根据密钥清单认定硬件操作已经发生，也不能仅根据可执行文件或动态库的存在认定程序已经实际调用。

## 5. Separate collection from verification · 区分采集与核验

The local verifier checks saved files and signed records against the supplied run and source. It neither runs a discovery collector nor grades the collector's output. Leave unobserved assets and operations unknown. Preserve organizer evidence separately until the collector has finalized its response. For a fixed offline assessment, see the [evaluation guide](../evaluation/README.md).

本地核验器根据本次运行及源码检查保存的文件与签名记录，不运行资产发现采集器，也不评价采集器的输出。未采集的资产与操作保留为未知。独立采集结果确认之前，组织者应单独保管完整证据。固定材料的离线测评请参阅[测评指南](../evaluation/README.md)。
