# F01 · Bank operations / 银行业务

For the default institution run, use the [benchmark runtime](../../portable/README.md). This guide covers an optional specialist workflow with its own prerequisites.

常规机构运行请使用[统一运行环境](../../portable/README.md)。本指南描述可选专项业务流程及其独立前置条件。

Follow a loan amendment from the branch to the archive. Compare the document, its signer and the previous receipt. Then trace how a deposit adjustment reaches the account check, the day-end controller and the staff signature. Rate publication and recovery use separate roles.

沿贷款修订追踪网点交件、归档、签名者与原回执，再看存款调整如何进入独立核账、日终关账和员工签署。利率发布和恢复演练由其他岗位承担。

## Linux specialist / Linux 专项运行

Use the [finance specialist host command](../../portable/README.md#finance-specialist-on-the-host--宿主机金融专项) with trusted preinstalled images. Run from the checkout on the host, with a new output directory outside the checkout. This command automatically completes both observation rounds and performs independent verification; it does not open an interactive collection session or claim external collector success.

使用[金融专项宿主机入口](../../portable/README.md#finance-specialist-on-the-host--宿主机金融专项)，先准备可信本地镜像，在仓库外选全新目录。本命令自动完成两个观察窗口及独立核验，不开启人工采集会话，也不代表外部采集器已成功。

```text
python -I -B -X utf8 portable/launch.py specialist accept F01 --out ../F01-finance --runtime-image <runtime-id> --node-image <node-id> --python-image <python-id>
```

The retained evidence volume and local receipts are private run output. See the runtime guide for the supported host scope and memory reserve. The following sections describe the optional original Windows-native specialist control; use those prerequisites and commands only if specifically exercising that control.

证据卷及回执是本机运行产物。宿主机支持范围和内存保护见运行指南。以下各节为可选 Windows 原生专项对照；仅在需要执行该原生对照时使用其独立的前置条件与命令。

## Prepare / 准备

Use the [Windows toolchain](../../environments/README.md) and [build the three supplier tools](../suppliers/README.md). Keep the build directory in `$dest`. From the repository root, check the application files without starting services. This source check does not verify the supplier build, tools, images or live services.

准备 [Windows 工具链](../../environments/README.md)，按说明[构建三个供应组件](../suppliers/README.md)，将构建目录保存在 `$dest`。从仓库根目录核对应用源码。此步不启动服务，也不核验供应组件构建、本地工具、镜像或实际运行状态。

~~~powershell
python -I -B -X utf8 scenarios/F01/assemble.py --base environments
~~~

Use the local Docker Desktop Linux engine with file sharing for the output path. Supply the full IDs of two trusted Linux x64 images already installed locally, one with Node.js 24 and one with Python 3.12+ and TLS. Both must lack declared volumes and health checks. The Python image must have no custom entrypoint. Set `$dockerCli` to the absolute path to docker.exe, `$trustedDigest` to its independently verified SHA-256 and the two image variables to full `sha256:…` IDs. The driver builds the loan programs locally from Go and C and imports temporary role images. It does not pull images.

使用本机 Docker Desktop 的 Linux 引擎，允许工作目录只读挂载。预备两份可信的 Linux x64 镜像，一份提供 Node.js 24，一份提供 Python 3.12 及以上版本和 TLS。两者均不声明卷或健康检查，Python 镜像不设自定义入口。将 `$dockerCli` 设为 docker.exe 绝对路径，将 `$trustedDigest` 设为独立核过的 SHA-256，两份镜像变量使用完整的 `sha256:…` 标识。贷款服务从 Go 和 C 源码本地构建，运行时临时导入角色镜像，不拉取镜像。

## Run / 运行

~~~powershell
$inputs = @(
  '--node', (Get-Command node.exe -CommandType Application | Select-Object -First 1).Source,
  '--go', (Get-Command go.exe -CommandType Application | Select-Object -First 1).Source,
  '--zig', (Get-Command zig.exe -CommandType Application | Select-Object -First 1).Source,
  '--openssl', (Get-Command openssl.exe -CommandType Application | Select-Object -First 1).Source,
  '--docker', $dockerCli, '--docker-sha256', $trustedDigest,
  '--node-image', $nodeImageId, '--python-image', $pythonImageId,
  '--suppliers', $dest, '--out', '../bank-session'
)
python -I -B -X utf8 scenarios/F01/run.py @inputs --pause
~~~

Finish both windows within 25 minutes of native startup. At each READY prompt, read the [window guide](../README.md) and use the declared scope under `estate/F01/round-N`. Generate the technical and forms indexes before leaving each window, for example:

请在原生启动后的 25 分钟内完成两轮。每次 READY 时按[采集窗口说明](../README.md)查看 `estate/F01/round-N` 中当轮的范围。转轮或关闭前分别生成技术和表单索引，例如：

~~~powershell
python -I -B -X utf8 scenarios/window.py F01 --run ../bank-session --round 1 --out ../bank-1.json
python -I -B -X utf8 scenarios/window.py F01 --run ../bank-session --round 1 --level forms --out ../bank-1-forms.json
~~~

Verify both indexes as described in the window guide. Enter `next` after round 1, repeat with round 2 and new index names, then enter `reset`. An early stop retains an incomplete result. Start another session in a new directory.

按窗口指南复核两份索引。第一轮结束输入 `next`，第二轮改用轮号 2 和新的索引文件名重复操作，再输入 `reset`。提前停止只保留未完成的结果，新会话使用新目录。

The loan inbox and archive span both windows. The reporter, deposit reconciliation, staff signing, rate and closing tasks run during the corresponding round and finish before READY. Match their records to the window identity and source hashes. Do not count their receipts as live endpoints. Check `deployed/window-N.json`, `deployed/cleanup.json`, `estate/F01/shutdown.json` and the final `completed.json` locally. Only this session's temporary resources are reclaimed. Keep the local build and receipts out of source control.

贷款收件和档案服务跨轮保留。报告、存款核账、员工签署、利率与关账任务在对应轮次执行，进入 READY 时已结束。用窗口标识和源码摘要核对记录，勿把回执当作仍在线的端点。在本机检查 `deployed/window-N.json`、`deployed/cleanup.json`、`estate/F01/shutdown.json` 与最终的 `completed.json`。驱动只回收本次临时资源，构建结果和回执留在本地。
