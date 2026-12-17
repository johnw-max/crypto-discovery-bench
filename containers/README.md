# Linux container runner

[Quick start](../README.md) · [中文指南](../README.zh-CN.md) · [Evidence review](../review/README.md)

Use a completed Windows run to build an isolated Linux network for one institution. The containers create new transport credentials and transfer the original documents and signed packets. This tests delivery and verification. To recalculate the business decisions, use the [review tool](../review/README.md). A Windows run with no collector is recorded as `not-collected`.

Preparation and verification require Python 3.11+ and a trusted local Go toolchain. Running the prepared case also requires a local Linux Docker engine. Docker imports locally built scratch filesystems. The runner downloads no dependencies, pulls no images and publishes no host ports.

## Prepare a case

Complete the [Windows quick start](../README.md#run-a-document-service) for C02 first. From the repository root, set `$Observed` to that output directory. Use new paths for `$Prepared` and `$Evidence`. Set the context to match your **local** engine.

先按[本地指南](../README.zh-CN.md#先看一家)完成 C02 的 Windows 双轮运行。以下命令在仓库根目录执行。`$Observed` 指向刚才的输出，`$Prepared` 和 `$Evidence` 分别使用新的构建目录和证据目录。准备和验证需要 Python 3.11 及以上版本和本地 Go 工具链。运行另需本地 Linux Docker 引擎，请按实际情况填写本地上下文。

```powershell
$Observed = '../document-run'
$Go = (Get-Command go -CommandType Application).Source
$Prepared = '../document-build'
$Evidence = '../document-evidence'
$LocalDockerContext = 'desktop-linux'
python -B containers/containers.py prepare --case C02 --root environments --observed $Observed --go $Go --out $Prepared
python -B containers/containers.py verify --case C02 --prepared $Prepared
python -B containers/containers.py run --case C02 --prepared $Prepared --out $Evidence --context $LocalDockerContext
```

Set `$Go` to a trusted local Go executable. `--arch amd64` is the default. Use `--arch arm64` for a local Linux arm64 engine. Add `--docker` with the local Docker CLI path if Docker is not on PATH. The engine context must use a local Unix socket or a local Docker Desktop named pipe.

To build all 32 cases together, supply a complete set of Windows runs and use `prepare --case all`. This shares one Go cache. The output includes one child directory per case. Select one prepared case or use `run --case all`; batch execution records individual failures while continuing with the remaining cases. To clear an interrupted execution, point `stop --out` to the evidence directory and provide the same context.

## What to compare

Within each run compare the negotiated service identity and the bytes actually delivered. Across runs compare document digests, receiver index output and the decision reached on each control. For a missing or unknown service name, record both a failed handshake and its original alert. The local and container TLS stacks can report different alerts for that same refusal. Keep scope gaps separate from a refused request. An omitted node has no eligible service or selected file in the observed scope.

## What the receipts show

- Each case has one dedicated internal bridge. The independent role containers run without elevated privileges, bind no host ports, and keep synthetic private keys in disposable memory-backed state. The file handoff uses the local file channel, even when the machine has a separate, normal TLS role.
- Business handoff verification uses the exact original two-round document bytes, a verified peer and a detached Ed25519 signature obtained with the transferred bytes. The receiver runs the Go executable built for that case. It retains wrong-round and modified-signature controls.
- Across the institution, nodes report the deployed repository files and selected file bytes, along with active, closed and absent listeners in scope. The [13 repository directories](../DIRECTORY.md#what-to-observe) include two handoff roles, eight processing steps and three shared components. Scope entries without supporting files or endpoint evidence are reported without creating placeholder nodes. The node checks DER and PEM identity, issuer signature, stored SSH pins and cross-node key reuse from installed bytes. An issuer signature check covers the stated key relationship only. It does not check validity time or revocation. The PKCS#12 store remains in the Windows run. Copied source files are for inspection and do not run as services.
- On cases with separate archive channels, the two names share a single retained listener. The client checks host-name and certificate pins, fresh local TLS/route evidence, cache versus backend delivery, the exact signed packet, and its separately pinned archive authority. Each authority pin is matched to its sealed public DER bytes. The signed archive context is verified after receipt. A change in source certificate equality is represented with freshly generated certificates and preserves known equality relationships. Missing collector observation is recorded separately from a running service's successful response.
- Container, network, and image cleanup is scoped to the current run. The imported image IDs and unique tags are inspected after cleanup. Prepared image files and runtime receipts remain in the requested output paths.

This runner does not launch a collector, run binaries from the observed Windows directory or invoke a model. Windows-only DLL execution, private keys, original signing secrets, virtual HSM claims, and operating-system-specific runtime capture are outside its Linux evidence. The encrypted archive's signature and envelope context can be checked without decrypting its contents. The containers directory contains only source and instructions. The sibling evaluation directory includes fictional data and public scoring guides. Keep prepared artifacts, runtime receipts, and any private grading material outside the source tree.

## Signed service graph

For each institution’s `services/graph.json`, preparation checks the original published repository files, source host scope, and independently sealed Ed25519 keys and transaction bytes. Each complete eight-service round is verified using a host-native Go checker before the Linux bundle is accepted. The same commands also check the standalone handoff, archive channels and individual nodes.

A service runs in the container of its own source host, including hosts whose names contain hyphens or digits. A host can contain multiple separate source repositories. Their exact files are listed in the node readback. Declared TLS services serve the original signed transaction on the internal bridge after all their upstream transactions pass signature and parent-digest checks. Declared file services use a local file handoff and verify that their scoped port refuses connections. An independent role reads the graph's final output, and the receipt ties each successful delivery to a producer's served count. Scoped listeners are removed after their round, followed by the case-owned containers, network, and image IDs.

The Linux run checks transport, declared service dependencies and receipt verification. A host is created only when its files or endpoints are in scope.

## Observe the live checkpoints

Add `--pause` to a single-case run to keep the current round open after the transfers and before the per-round listeners close. At the first `READY` enter `next`. At the second enter `finish`. An unexpected line or closed input stops the exercise and triggers cleanup. The default run advances automatically. The flag never publishes a port or launches a collector. A checkpoint and its acknowledgement establish availability for inspection, not evidence of an external collection.

Use the current case and round only. A source hostname that would collide with a different role's routing alias gets a separate local hostname. The container receipt preserves both `sourceHostname` and `hostname`. Keep full receipts with the organizer. The [review tool](../review/README.md) compares the transferred transactions with a fresh calculation from the corresponding local run.

## 容器观察与复核

默认连续运行两轮。单家运行时可在 `run` 命令末尾添加 `--pause`，第一次看到 `READY` 时输入 `next`，第二次输入 `finish`。输入意外内容或关闭输入会触发清理。若运行中断，使用相同的本地上下文执行 `python -B containers/containers.py stop --out $Evidence --context $LocalDockerContext`。批量准备和运行可用 `--case all`，需完整的 Windows 运行记录。

每家使用独立的内部网络，不拉取镜像，不发布宿主机端口。容器生成新的传输凭据，按实际主机分布读取 13 个仓库目录中的文件并传递已有签名记录。跨环境比对交付内容、接收索引及反例结果，不要求新旧传输证书指纹相同。检查签发关系不能替代有效期或吊销检查。SSH 材料只供文件核对，PKCS#12 存储保留在 Windows 端。

容器不会启动采集器，也不重算八个处理步骤的业务结果。观察窗口仅表明服务可供核查。完整回执由组织者留存，使用[复核工具](../review/README.md)单独复算。
