# Linux container runner · Linux 容器运行

[English overview](../README.md) · [中文总览](../README.zh-CN.md) · [Benchmark runtime / 统一运行环境](../portable/README.md) · [Evidence review / 证据复核](../review/README.md) · [Remote scanning profiles / 远程扫描配置](REMOTE-SCAN.md)

This optional runner uses completed, verified institution observations and their matching source environment to build a corresponding isolated Linux network. It recreates the transport identities and verifies delivery of the original signed business material between separate containers. Use the [evidence review tool](../review/README.md) to recalculate the business processing decisions independently.

这项可选工具根据已完成且核验通过的机构观察记录及其对应源码环境，构建相应的隔离 Linux 网络，重新生成传输身份，在相互独立的容器之间传递并核验原来的业务签名材料。若要独立复算业务处理结果，请使用[证据复核工具](../review/README.md)。

## 1. Prepare and run · 准备与运行

Preparation and offline verification require Python 3.11+ and a trusted local Go executable for preparation. Execution additionally requires a local Linux Docker engine. The default scratch runner imports locally built filesystems, downloads no dependencies, pulls no images and publishes no ports on the host. The separately authorized standard access profile is optional.

准备和离线核验需要 Python 3.11 或更高版本，准备过程还需可信的本地 Go 可执行文件。实际运行需要本地 Linux Docker 引擎。默认 scratch 运行器导入本机构建的文件系统，不下载依赖、不拉取镜像，也不发布宿主机端口。标准授权访问为可选配置。

For the default Linux amd64 runtime, generate fresh observations with the pinned source and platform profile. Use a Linux amd64 environment with the tools documented in the [benchmark runtime guide](../portable/README.md), a trusted Go executable and access to a local Docker Linux engine. All output paths should be new and outside the source checkout. Give preparation the complete benchmark repository; it verifies the observation profile against the canonical source and independently derives the matching portable inventory.

对于默认 Linux amd64 运行方式，应生成一个独立的派生源码目录，并从相同锁定源码及平台配置生成新的机构观察记录。以下命令在具备[统一运行环境指南](../portable/README.md)所列工具、可信 Go 程序和本地 Docker Linux 引擎的 Linux amd64 环境中执行；输出路径均须为仓库外的新目录。Linux 派生的观察记录不能与 Windows 专项源码目录混用。

```sh
Observed=../document-run
Prepared=../document-build
Evidence=../document-evidence
LocalDockerContext=default
python3 -I -B portable/launch.py accept C02 --out "$Observed"
python3 -I -B portable/launch.py verify C02 --out "$Observed"
python3 -B containers/containers.py prepare --case C02 --root . --observed "$Observed" --go "$(command -v go)" --out "$Prepared"
python3 -B containers/containers.py verify --case C02 --prepared "$Prepared"
python3 -B containers/containers.py run --case C02 --prepared "$Prepared" --out "$Evidence" --context "$LocalDockerContext"
```

For platform-specific native observations, use their matching [native source and toolchain guide](../environments/README.md). The source and observation manifests must match exactly.

如需原生平台专项观察记录，请使用对应的[原生工具链指南](../environments/README.md)及其匹配源码环境，源文件与观察记录的清单必须匹配。

Cold offline Go compilation may take several minutes on smaller hosts. Preparation has no fixed compilation deadline; interrupt the command if you need to cancel it.

| Command / 命令 | Purpose / 用途 |
| --- | --- |
| `prepare` | Build and bind a Linux bundle from a completed local run, without Docker. 根据完整本地运行构建并绑定 Linux 运行包，不调用 Docker。 |
| `verify` | Check the prepared files and their bindings offline. 离线核验准备好的文件与绑定关系。 |
| `run` | Start the selected institution on the local engine and save the runtime receipt. 在本地引擎启动所选机构并保存运行回执。 |
| `stop` | Clean up only the resources recorded for an interrupted run. 仅清理中断运行所记录的资源。 |

Pass a trusted local Go executable to `--go`. `--arch amd64` is the default for preparation; the tool also exposes `--arch arm64` for a corresponding local arm64 engine, but this architecture has not been independently validated. Use `--docker` to specify the local Docker CLI if it is not on `PATH`. The context must resolve to a local Unix socket or supported local Docker Desktop named pipe.

`--go` 必须指向可信的本地 Go 可执行文件。准备阶段的默认架构为 `--arch amd64`，工具也提供针对本地 arm64 引擎的 `--arch arm64` 选项，但该架构尚未独立验收。若 Docker CLI 不在 `PATH` 中，可通过 `--docker` 指定其路径。context 必须对应本地 Unix socket 或受支持的本地 Docker Desktop 命名管道。

To prepare all 32 cases, first obtain all 32 completed, verified runs using one matching source environment, then use `prepare --case all`. Preparation shares one Go cache and stores each case in a child directory. Use `verify --case all` and `run --case all` against the corresponding prepared bundle. When more than one case is run, the evidence root contains one child directory per case. Batch execution records individual failures while continuing with the remaining cases.

如需准备全部 32 家机构，须先完成同一匹配源码环境下的 32 家运行及核验，再使用 `prepare --case all`。准备过程共用一套 Go 缓存，每家机构分别保存于子目录。针对相应的准备目录可以使用 `verify --case all` 和 `run --case all`。运行多家时，证据根目录下为各机构分别建立子目录；单家失败会被记录，其他机构仍继续执行。

## 2. Observe the running environment · 观察运行现场

Add `--pause` to a single-institution `run` command to keep each round available for inspection after transfers and before the scoped listeners close. At the first `READY`, enter `next`; at the second, enter `finish`. The normal run advances automatically. Unexpected input or a closed input stream terminates the exercise and triggers cleanup.

单家运行时，可以在 `run` 命令末尾追加 `--pause`，使每轮交接结束后、当轮监听关闭前保留现场。首次看到 `READY` 时输入 `next`，第二次输入 `finish`。默认模式自动推进两轮；输入意外内容或关闭输入流将终止演练并触发清理。

The checkpoint indicates that a service is available for inspection, not that an external collector has observed it. Named business endpoints preserve their original source DNS identity; read the current connection target for the actual address and port, and its sourceEndpoint locator for exact source reconciliation. Endpoint existence and business forwarding are separate; a disabled forwarding route can still be available for TLS inspection. Add --scope to generate the current target scope; optional authorized SSH and independent reference observations are described in [remote scanning profiles](REMOTE-SCAN.md). Only inspect the current institution and round within the authorized local environment. A source hostname that would collide with another routing alias may receive a separate local hostname; the receipt preserves both `sourceHostname` and `hostname`.

观察窗口只表明服务可供核查，并不证明外部采集器已经完成采集。应在获准的本地环境中仅观察当前机构与轮次。源主机名与其他角色的路由别名冲突时，可能分配不同的本地主机名；回执同时保留 `sourceHostname` 和 `hostname`。 追加 --scope 生成当前目标范围；可选标准 SSH 授权及独立参考观测见[远程扫描配置](REMOTE-SCAN.md)。

If an interrupted run left its cleanup state and receipt, use the same local Docker context and evidence path:

如果中断运行已留下清理状态及回执，可使用相同的本地 Docker context 和证据目录进行清理：

```sh
python3 -B containers/containers.py stop --out "$Evidence" --context "$LocalDockerContext"
```

Cleanup is restricted to the containers, network and exact imported image IDs associated with that run. Prepared files and evidence receipts remain in their output locations.

清理范围限于本次运行对应的容器、网络和实际导入的镜像 ID，不影响其他环境。准备文件及证据回执保留在各自输出目录。

## 3. What the evidence shows · 证据及其边界

Each institution runs on a dedicated internal Docker bridge. Roles use separate unprivileged containers, publish no host ports and retain new synthetic transport secrets in disposable memory-backed working state. File-based handoffs remain file-based, even when a related machine also has a TLS role.

每家机构使用独立的内部 Docker bridge 网络。各角色在单独的非特权容器内运行，不发布宿主机端口，新生成的合成传输密钥保留于临时内存工作区。即使相关主机还提供 TLS 服务，原有文件交接仍使用文件通道。

### Network delivery and certificates · 网络交付与证书

Within a run, compare the verified service name, certificate identity and delivered bytes. Across environments, compare the original business document digests, receiver index output and control results rather than requiring identical transport certificate fingerprints. Fresh certificates preserve supported key and certificate relationships, but are not the original source-environment transport credentials.

同一次运行中，应对照核验的服务名、证书身份及实际投递字节。跨环境比较时，应核对原始业务文档摘要、接收方索引输出与对照项结果，不要求传输证书指纹相同。新生成的证书保留有证据支持的密钥与证书关系，但不是原来源环境的传输凭据。

A missing source observation must remain distinct from a rejected request. Archive observations distinguish absence of source collection, a sampled endpoint and an unsampled endpoint. Live probes can record refusal; a missing file or unobserved service cannot establish that refusal. TLS stacks on Windows and Linux may report different alerts for the same rejection.

应将源环境未观测与现场请求被拒绝区分开来。档案观察会分别记录源环境无采集、端点已采样及端点未采样的情况。现场探测可以记录拒绝，但缺失文件或未采集服务不能证明拒绝已经发生。同一种拒绝在 Windows 与 Linux 的 TLS 实现中也可能产生不同告警。

### Files, keys and archive material · 文件、密钥与档案材料

The node receipts describe deployed repository files, selected file bytes and scoped listener states. Nodes without supporting files or endpoints are not created merely because a name appears in an inventory. Certificate checks can compare DER and PEM identity, issuer signatures and key relationships; verifying an issuer signature does not establish certificate validity time or revocation status. SSH pins are file evidence only. The original PKCS#12 store remains in the source environment.

节点回执记载部署仓文件、选定文件内容与纳入范围的监听状态，不能仅因清单中出现某个名称就创建缺少文件或端点证据的节点。证书检查可核对 DER 与 PEM 身份、签发签名及密钥关系，但签发者签名验证不证明证书仍在有效期内或未被吊销。SSH pin 仅为文件证据，原 PKCS#12 存储保留在来源环境。

For the archive channels, the client checks the individual service name and pinned certificate, route and cache/backend delivery evidence, the exact signed packet and its independently pinned archive authority. The signed archive context can be checked without decrypting the contents. A successful archive read does not imply that a separate original business transfer occurred over the network.

档案通道的客户端分别核对服务名、固定证书身份、路由与缓存/后端交付证据、确切签名报文及独立固定的档案签发身份。可以核验签名档案的上下文而不解密其内容。档案读取成功并不意味着独立的原始业务交接通过网络发生。

### Signed processing chain · 签名业务处理链

The 13 deployed repository directories comprise publishing and reception roles, eight processing steps and three shared components. During preparation, the original published source, host scope, sealed Ed25519 public-key identities and signed records are checked. When the service graph is available, both rounds are verified with a host-native Go checker before the Linux bundle is accepted.

13 个部署仓目录包括发布与接收角色、八个处理步骤和三个共享部件。准备阶段核查对应的公开源码、主机范围、固定的 Ed25519 公钥身份及签名记录。存在服务关系图时，Linux 运行包在接受之前需使用本机 Go 核验程序检查两轮记录。

Each processing service runs in its corresponding container. TLS delivery uses the original signed transaction after verifying upstream signatures and parent digests. File delivery verifies the local handoff and that its scoped port refuses connections. An independent recipient records final delivery, while receipt controls check wrong rounds, keys, parent relationships and related transport conditions. These are checks of delivery and verification, not a fresh execution of the original eight business algorithms. Recalculate those results with the [evidence review tool](../review/README.md).

各处理服务运行在对应容器中。TLS 交付在核验上游签名及父记录摘要后传递原始签名交易；文件交接则检查本地交付及指定端口确实拒绝连接。独立接收角色记录最终交付，回执中的对照项核查错误轮次、密钥、上游关系及相关传输条件。这些检查针对交付和核验，而非重新执行原来的八个业务处理算法。若需复算业务结果，请使用[证据复核工具](../review/README.md)。

## 4. Scope and custody · 范围与保管

The runner itself does not launch a discovery collector, execute binaries from the observed source directory or invoke a model. An explicitly authorized external scanner can collect current scoped files through the optional standard access profile. Original source-environment private keys and signing secrets are not transferred. Windows-specific DLL execution, operating-system runtime captures and actual hardware security module operations remain outside the Linux evidence. Copied source files are for inspection, not for execution as services.

运行器不启动资产发现采集器、不执行来源观察目录中的二进制文件，也不调用模型。来源环境的原有私钥及签名秘密不转移至容器。Windows 专属 DLL 执行、操作系统运行采集及真实硬件安全模块操作不属于 Linux 证据范围。复制的源文件仅用于检查，不作为服务执行。

A single-case `run` writes `receipt.json` to the evidence directory; a multi-case run writes it under the corresponding institution's subdirectory. Keep full receipts and prepared artifacts outside the source checkout and separate from independent collector results. See the [institution directory](../DIRECTORY.md) and [offline evaluation guide](../evaluation/README.md) for the separate collection and assessment paths.

单家 `run` 将 `receipt.json` 保存至证据目录；多家运行则分别保存至相应机构子目录。完整回执和准备文件应保管于源代码仓库之外，与独立采集结果分开。有关采集与测评的不同路径，请参阅[机构目录](../DIRECTORY.md)和[离线测评指南](../evaluation/README.md)。
