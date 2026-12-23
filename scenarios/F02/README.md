# F02 · Merchant acquiring / 多渠道收单

For the default institution run, use the [benchmark runtime](../../portable/README.md). This guide covers an optional specialist workflow with its own prerequisites.

常规机构运行请使用[统一运行环境](../../portable/README.md)。本指南描述可选专项业务流程及其独立前置条件。

This exercise connects two checkout services to one authorization ledger. A separate return path links a signed notice to a wallet capture and reconciliation. The two observation windows span a change of route. All payment data is fictional.

两套收银服务共用一个授权账。另一条回传链把签名通知、钱包交易和对账连接起来。两轮观察覆盖一次路由变化。付款数据均为虚构。

## Linux specialist / Linux 专项运行

Use the [finance specialist host command](../../portable/README.md#finance-specialist-on-the-host--宿主机金融专项) with trusted preinstalled images. Run from the checkout on the host, with a new output directory outside the checkout. This command automatically completes both observation rounds and performs independent verification; it does not open an interactive collection session or claim external collector success.

使用[金融专项宿主机入口](../../portable/README.md#finance-specialist-on-the-host--宿主机金融专项)，先准备可信本地镜像，在仓库外选全新目录。本命令自动完成两个观察窗口及独立核验，不开启人工采集会话，也不代表外部采集器已成功。

```text
python -I -B -X utf8 portable/launch.py specialist accept F02 --out ../F02-finance --runtime-image <runtime-id> --node-image <node-id> --python-image <python-id>
```

The retained evidence volume and local receipts are private run output. See the runtime guide for the supported host scope and memory reserve. The following sections describe the optional original Windows-native specialist control; use those prerequisites and commands only if specifically exercising that control.

证据卷及回执是本机运行产物。宿主机支持范围和内存保护见运行指南。以下各节为可选 Windows 原生专项对照；仅在需要执行该原生对照时使用其独立的前置条件与命令。

## Check the source · 静态核验

Run from the repository root with Python 3.12 or later. This checks the public base and scenario-specific source inputs. It does not verify the local tools, supplier build, images or deployed services.

在仓库根目录用 Python 3.12 及以上版本执行。此命令只核对公开基础环境和本场景的源码，不核验本机工具、供应组件构建、镜像或部署后的服务。

~~~powershell
python -I -B -X utf8 scenarios/F02/field.py check --base environments
~~~

## Local trial · 本地试验

Use the Windows x64 [toolchain](../../environments/README.md) and a fresh [supplier build](../suppliers/README.md). Keep its output directory in $dest. Use trusted local tools only. Set $dockerCli to the absolute path to docker.exe and $trustedDigest to the SHA-256 you verified for that CLI. Set $pythonImageId and $nodeImageId to the full, distinct sha256 image IDs of two trusted Linux x64 images already on the local Docker Desktop Linux engine.

使用 Windows x64 [工具链](../../environments/README.md)并[重新构建供应组件](../suppliers/README.md)，将构建目录保存在 $dest。只使用可信的本地工具。设置 $dockerCli 为 docker.exe 绝对路径，$trustedDigest 为独立核实的 CLI SHA-256。将 $pythonImageId 和 $nodeImageId 设为本地 Docker Desktop Linux 引擎中两份可信 Linux x64 镜像各自的完整 sha256 标识。

Images must have no declared volumes, health checks or exposed ports. One must provide Python 3 with TLS and no custom entrypoint. The other must provide Node.js with AES key wrap with padding. The engine must permit read-only mounts from the workspace. Choose a short local directory without commas. The launcher checks image metadata and never pulls an image.

镜像不能声明挂载卷、健康检查或开放端口。一份须提供支持 TLS 的 Python 3 且无自定义入口，另一份须提供支持带填充 AES 密钥封装的 Node.js。引擎须允许从工作目录只读挂载。选用不含逗号的本地短路径。入口会核对镜像元数据，不拉取镜像。

~~~powershell
$run = Join-Path ([System.IO.Path]::GetTempPath()) ('merchant-' + [guid]::NewGuid())
Write-Host "Run directory: $run"
$inputs = @(
    '--base', 'environments', '--suppliers', $dest, '--out', $run,
    '--docker', $dockerCli, '--docker-sha256', $trustedDigest,
    '--python-image', $pythonImageId, '--node-image', $nodeImageId,
    '--node', (Get-Command node.exe -CommandType Application | Select-Object -First 1).Source,
    '--openssl', (Get-Command openssl.exe -CommandType Application | Select-Object -First 1).Source,
    '--go', (Get-Command go.exe -CommandType Application | Select-Object -First 1).Source,
    '--zig', (Get-Command zig.exe -CommandType Application | Select-Object -First 1).Source
)
python -I -B -X utf8 scenarios/F02/field.py start @inputs
~~~

Keep the output local. It includes the operator's tool paths and image IDs. The launcher's own checks do not run a collector. At each READY prompt, follow the [window guide](../README.md) and collect only the selected synthetic targets in `observations/F02/round-N/scope.json` for that window. The checkout listeners use loopback. The clearing service runs on an internal network without published host ports and ends before READY. The isolated wallet workers have no network. Use the local files as evidence of short-lived jobs. A historical receipt alone cannot prove a live listener.

输出包含操作者本机工具路径和镜像标识，仅留本地。入口自身不运行采集器。每次 READY 时按[采集窗口说明](../README.md)，只采集当轮 `observations/F02/round-N/scope.json` 列明的合成对象。收银监听使用回环。清算服务在内部网络运行，不映射宿主端口，并在 READY 前退出。钱包隔离进程禁用网络。短时任务以当轮文件为证，仅凭历史回执无法证明正在监听。

Save and verify the technical and forms indexes for each round. For example, from a second PowerShell window, enter the run directory printed by the launcher:

每轮分别保存并核对技术和表单索引。例如，在第二个 PowerShell 窗口中，输入启动命令显示的运行目录：

~~~powershell
$run = Read-Host "Run directory printed by the launcher"
python -I -B -X utf8 scenarios/window.py F02 --run $run --round 1 --out ../merchant-1.json
python -I -B -X utf8 scenarios/window.py F02 --run $run --round 1 --level forms --out ../merchant-1-forms.json
~~~

Enter `next` after round 1 and repeat for round 2 with different index names. Enter `reset` to close; in round 1 it stops early. After a complete run, use the original output directory, tools, Python version, supplier build and image IDs to verify saved files and signatures. Verification starts no containers. On interruption, retain the output and check this run's resource identifiers. Never run a global cleanup.

第一轮结束输入 `next`，第二轮改用轮号 2 和新的索引文件名重复操作。结束时输入 `reset`；第一轮输入则提前停止。完整运行后，沿用原输出目录、工具、Python 版本、供应组件构建和镜像标识复核文件及签名。复核不启动容器。中断后保留输出，只检查本次运行的资源标识，不做全局清理。

~~~powershell
python -I -B -X utf8 scenarios/F02/field.py verify @inputs
~~~
