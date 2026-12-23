# F04 · Insurance underwriting and claims / 保险承保与理赔

For the default institution run, use the [benchmark runtime](../../portable/README.md). This guide covers an optional specialist workflow with its own prerequisites.

常规机构运行请使用[统一运行环境](../../portable/README.md)。本指南描述可选专项业务流程及其独立前置条件。

Follow a broker submission through underwriting and policy issuance. Compare a claim, its instruction queue and its archive receipt across two observation windows. This local simulation handles synthetic records only. It cannot send a payment.

在两轮观察中，跟踪经纪交件、核保与保单签发，核对理赔记录、指令队列和归档回执。演练只处理本机生成的合成记录，无实际付款功能。

## Linux specialist / Linux 专项运行

Use the [finance specialist host command](../../portable/README.md#finance-specialist-on-the-host--宿主机金融专项) with trusted preinstalled images. Run from the checkout on the host, with a new output directory outside the checkout. This command automatically completes both observation rounds and performs independent verification; it does not open an interactive collection session or claim external collector success.

使用[金融专项宿主机入口](../../portable/README.md#finance-specialist-on-the-host--宿主机金融专项)，先准备可信本地镜像，在仓库外选全新目录。本命令自动完成两个观察窗口及独立核验，不开启人工采集会话，也不代表外部采集器已成功。

```text
python -I -B -X utf8 portable/launch.py specialist accept F04 --out ../F04-finance --runtime-image <runtime-id> --node-image <node-id>
```

The retained evidence volume and local receipts are private run output. See the runtime guide for the supported host scope and memory reserve. The following sections describe the optional original Windows-native specialist control; use those prerequisites and commands only if specifically exercising that control.

证据卷及回执是本机运行产物。宿主机支持范围和内存保护见运行指南。以下各节为可选 Windows 原生专项对照；仅在需要执行该原生对照时使用其独立的前置条件与命令。

## Requirements / 准备工作

Use the repository root and preserve LF line endings. Follow the [Windows toolchain guide](../../environments/README.md) for Windows x64, Python 3.14, Node.js 24.19, OpenSSL 3.5.7, Go 1.26.8 and Zig 0.14.1. See the [compiler pins](../../environments/build_local.py). Place trusted executables on PATH or pass `--node`, `--openssl`, `--go`, `--zig` and `--docker`.

Start a local Linux container engine with the Docker CLI, local directory sharing, internal bridge networking and tmpfs support. Supply the full ID of a trusted **already installed** Linux Node.js 24.19 image with `/usr/local/bin/node`, `node:sqlite` and no declared volumes. The launcher uses the local named pipe `dockerDesktopLinuxEngine` by default. Use `--engine docker_engine` only for a local Linux engine on that pipe. No image download or engine configuration is performed.

从仓库根目录操作，保留 LF 换行。按[本机工具链说明](../../environments/README.md)准备 Windows x64、Python 3.14、Node.js 24.19、OpenSSL 3.5.7、Go 1.26.8、Zig 0.14.1，并核对[编译器摘要](../../environments/build_local.py)。可用 PATH 或上述参数指定可信程序。

本机需有 Docker CLI 和已经运行的 Linux 容器引擎，支持目录共享、内部桥接网及 tmpfs。自备已安装的可信 Linux Node.js 24.19 镜像，包含 `/usr/local/bin/node`、`node:sqlite`，无预声明卷。默认连接本机 `dockerDesktopLinuxEngine` 命名管道。若 Linux 引擎使用本机 `docker_engine` 管道，可指定 `--engine docker_engine`。入口不拉取镜像或更改引擎配置。

The internal bridge requests a random /28 from the scenario's private address pool. Docker rejects a conflict. The run stops without inspecting or changing other networks.

内部桥接网络从本场景的私有地址范围随机选择一个 /28 网段。若 Docker 报地址冲突，本次运行停止，不查询或更改其他网络。

## Run / 运行

The first command checks source hashes only. For the live run, enter the full image ID (`sha256:` and 64 lowercase hex characters) and use a new, short local path outside the checkout. Omit `--pause` for automatic progression without a collection interval.

第一条命令只核对源码摘要。实际运行时输入本机镜像完整 ID（`sha256:` 加 64 位小写十六进制），在仓库外使用全新的本地短路径。去掉 `--pause` 可自动转轮，届时不会保留人工采集时间。

```powershell
python -I -B -X utf8 scenarios/F04/run.py --check
$imageId = Read-Host "Local Linux Node image ID"
python -I -B -X utf8 scenarios/F04/run.py --out ../insurance-live --image $imageId --pause
```

At `OPEN F04 1`, use only `front-1/collection` and loopback addresses in `front-1/targets.json`. Preserve the listed DNS name as SNI. Never follow addresses in configs or inventory, reach into the internal bridge or execute collected files. Use the supplied forms in order, recording interviews after collection. Finish active connections before entering `next`. Repeat with `front-2` and its own target list, then enter `reset`. Enter `stop` to close early. Use a fresh path for another run.

出现 `OPEN F04 1` 后，只可采集 `front-1/collection` 与 `front-1/targets.json` 的回环目标。按清单域名设置 SNI。不要按配置或登记表中的地址发起访问，不进入内部桥接网或执行采集文件。按顺序使用业务表单，采集结束再录入当轮访谈。断开所有连接后输入 `next`。第二轮只用 `front-2` 的文件和目标，结束时输入 `reset`。输入 `stop` 可提前关闭，重跑须另选新目录。

Before entering `next` or `reset`, save and verify the technical and forms indexes for each window using the [window guide](../README.md), for example:

输入 `next` 或 `reset` 前，按[采集窗口说明](../README.md)分别保存并复核当轮的技术和表单索引，例如：

~~~powershell
python -I -B -X utf8 scenarios/window.py F04 --run ../insurance-live --round 1 --out ../insurance-1.json
python -I -B -X utf8 scenarios/window.py F04 --run ../insurance-live --round 1 --level forms --out ../insurance-1-forms.json
~~~

Repeat with round 2 and different index names before closing the session.

关闭会话前，改用轮号 2 和新的索引文件名重复操作。

## Boundaries and records / 边界与记录

Three roles use disconnected containers. Two others exchange data over a dedicated internal TLS link without published host ports. The other local workers share a Windows host. The local runtime checks artifact integrity, process shutdown and resource removal, then writes `complete.json`. The two indexes bind the observation files to the corresponding scope. No collector is bundled. Completion does not establish external collection, hardware use or production activity.

三个岗位使用断网容器，另两个岗位通过独立内部网络上的 TLS 连接交接，无宿主端口发布。其余本机工作进程共享 Windows 主机。运行程序核对材料完整性、进程退出和资源回收后记录 `complete.json`，两份索引对应各轮可见文件与采样范围。未附采集器。完成标记不能证明外部采集、实体硬件调用或生产活动。

Keep the output private. The `native` directory and runtime logs are for local inspection only. If interrupted, keep `runtime.log` and inspect shutdown records in `native/F04` and `native/F04/operations`. Treat missing confirmation as incomplete. Check ownership by this run's IDs and labels before any manual cleanup. Never prune shared resources.

运行输出仅供本地保管。`native` 和运行日志不交给采集器。如中断，请保留 `runtime.log`，核对 `native/F04` 及其 `operations` 中的关闭记录。缺少确认时按未完成处理。手工清理前须按本次 ID 与标签确认归属，勿清理共享资源。
