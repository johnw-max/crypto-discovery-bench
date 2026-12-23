# F03 · Securities settlement / 证券交收

For the default institution run, use the [benchmark runtime](../../portable/README.md). This guide covers an optional specialist workflow with its own prerequisites.

常规机构运行请使用[统一运行环境](../../portable/README.md)。本指南描述可选专项业务流程及其独立前置条件。

Follow an instruction across the cash and securities records. Match the member identity and mandate to each leg, then check which receipt was available at the time of release. Review the recovery exercise separately.

沿一份交割指令核对现金与证券两条记录。将会员身份和授权与资金及证券两边的回执对应起来，再检查放行时已有的证据，并与恢复演练分开记录。

## Linux specialist / Linux 专项运行

Use the [finance specialist host command](../../portable/README.md#finance-specialist-on-the-host--宿主机金融专项) with trusted preinstalled images. Run from the checkout on the host, with a new output directory outside the checkout. This command automatically completes both observation rounds and performs independent verification; it does not open an interactive collection session or claim external collector success.

使用[金融专项宿主机入口](../../portable/README.md#finance-specialist-on-the-host--宿主机金融专项)，先准备可信本地镜像，在仓库外选全新目录。本命令自动完成两个观察窗口及独立核验，不开启人工采集会话，也不代表外部采集器已成功。

```text
python -I -B -X utf8 portable/launch.py specialist accept F03 --out ../F03-finance --runtime-image <runtime-id> --node-image <node-id>
```

The retained evidence volume and local receipts are private run output. See the runtime guide for the supported host scope and memory reserve. The following sections describe the optional original Windows-native specialist control; use those prerequisites and commands only if specifically exercising that control.

证据卷及回执是本机运行产物。宿主机支持范围和内存保护见运行指南。以下各节为可选 Windows 原生专项对照；仅在需要执行该原生对照时使用其独立的前置条件与命令。

## Setup / 准备

Use the [Windows x64 toolchain](../../environments/README.md). The Python driver requires Python 3.12 or later. Use a trusted local Docker CLI and an existing Linux engine. The two distinct local x64 images must support Node.js 24 with built-in SQLite, and Python 3.12+ with OpenSSL 3, respectively. Do not use images with custom startup scripts, declared volumes or health checks. Set `$nodeImageId` (Node.js) and `$pythonImageId` (Python) to full image IDs beginning with `sha256:`. Put the tools on PATH or provide `--node`, `--go`, `--zig`, `--openssl` and `--docker` explicitly.

按 [Windows x64 工具链指南](../../environments/README.md)准备。入口需要 Python 3.12 及以上版本，并使用可信的本机 Docker 命令和已有的 Linux 引擎。两份不同的本地 x64 镜像分别提供带内置 SQLite 的 Node.js 24 和含 OpenSSL 3 的 Python 3.12 及以上版本。不要使用自带定制启动脚本、声明卷或健康检查的镜像。将 `$nodeImageId`（Node.js）和 `$pythonImageId`（Python）设为以 `sha256:` 开头的完整镜像标识。工具放入 PATH，或显式指定 `--node`、`--go`、`--zig`、`--openssl` 和 `--docker`。

## Run / 运行

From the repository root, use separate new directories on a local fixed drive, outside the checkout, without links, commas, quotes or line breaks. The first command assembles files only. The second starts a new two-round session on the local engine.

从仓库根目录执行，每条命令在本地固定磁盘、仓库之外使用全新目录。路径中不要包含链接、逗号、引号或换行。第一条仅装配文件，第二条在本地引擎即时启动两轮演练。

~~~powershell
python -I -B -X utf8 scenarios/F03/run.py --assemble-only --out ../settlement-sources
python -I -B -X utf8 scenarios/F03/run.py --pause --out ../settlement-session --pipe dockerDesktopLinuxEngine --node-image $nodeImageId --python-image $pythonImageId
~~~

At READY, use the [window guide](../README.md) to save and verify the technical and forms indexes for that round, for example:

每次 READY 时按照[采集窗口说明](../README.md)从本次输出目录生成并复核当轮技术和表单索引，例如：

~~~powershell
python -I -B -X utf8 scenarios/window.py F03 --run ../settlement-session --round 1 --out ../settlement-1.json
python -I -B -X utf8 scenarios/window.py F03 --run ../settlement-session --round 1 --level forms --out ../settlement-1-forms.json
~~~

Enter `next` after round 1, repeat with round 2 and different index names, then enter `reset`. For a completed session, inspect `F03/files.json` and `F03/shutdown.json`. Review identity, mandate, release, redelivery and recovery records after collection. A completed short-lived role leaves a receipt even when no service remains available to contact.

第一轮结束输入 `next`，第二轮改用轮号 2 和新的索引文件名重复操作，再输入 `reset`。完成后核对 `F03/files.json` 和 `F03/shutdown.json`。当轮技术记录涵盖身份、授权、放行、再投递与恢复，留待采集结束后再查。短时任务结束后仍可能保留回执，不能据此判断服务仍在线。
