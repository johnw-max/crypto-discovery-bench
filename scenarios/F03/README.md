# F03 · Securities settlement / 证券交收

Follow an instruction across the cash and securities records. Match the member identity and mandate to each leg, then check which receipt was available at the time of release. Compare the result with the recovery exercise.

沿一份交割指令核对现金与证券两条记录。把会员身份、授权和各腿的回执对应起来，再检查放行时已有的证据，并与恢复演练分开记录。

## Setup / 准备

Use the [Windows x64 toolchain](../../environments/README.md). The Python driver requires Python 3.12 or later. Use a trusted local Docker CLI and an existing Linux engine. The two local x64 images must support Node.js 24 with built-in SQLite, and Python 3.12+ with OpenSSL 3, respectively. Do not use images with custom startup scripts, declared volumes or health checks. Set the two variables to full image IDs beginning with `sha256:`. Put the tools on PATH or provide `--node`, `--go`, `--zig`, `--openssl` and `--docker` explicitly.

按 [Windows x64 工具链指南](../../environments/README.md)准备。入口需要 Python 3.12 及以上版本，并使用可信的本机 Docker 命令和已有的 Linux 引擎。两份本地 x64 镜像分别提供带内置 SQLite 的 Node.js 24 和含 OpenSSL 3 的 Python 3.12 及以上版本。不要使用自带定制启动脚本、声明卷或健康检查的镜像。将两个镜像变量设为以 `sha256:` 开头的完整标识。工具放入 PATH，或显式指定 `--node`、`--go`、`--zig`、`--openssl` 和 `--docker`。

## Run / 运行

From the repository root, use separate new directories. The first command assembles files only. The second starts a new two-round session on the local engine.

从仓库根目录执行，每条命令使用全新目录。第一条仅装配文件，第二条在本地引擎即时启动两轮演练。

~~~powershell
python -I -B -X utf8 scenarios/F03/run.py --assemble-only --out ../settlement-sources
python -I -B -X utf8 scenarios/F03/run.py --pause --out ../settlement-session --pipe dockerDesktopLinuxEngine --node-image $nodeImageId --python-image $pythonImageId
~~~

At READY, use the [window index](../README.md) with the run directory, then enter `next` for round 1 and `reset` for round 2. For a completed session, inspect `F03/files.json` and `F03/shutdown.json`. The round's technical records include identity, mandate, release, redelivery and recovery. Check them after observation. A completed short-lived role leaves a receipt even when no service remains available to contact.

每次 READY 时从本次输出目录生成[窗口索引](../README.md)。首轮采集后输入 `next`，第二轮输入 `reset`。完成后核对 `F03/files.json` 和 `F03/shutdown.json`。当轮技术记录涵盖身份、授权、放行、再投递与恢复，留待采集结束后再查。短时任务结束后仍可能保留回执，不能据此判断服务仍在线。
