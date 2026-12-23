# Specialist two-round workflows / 专项跨系统双轮演练

[Institution directory / 机构目录](../DIRECTORY.md) · [Benchmark runtime / 统一运行环境](../portable/README.md) · [Native toolchain / 原生专项工具链](../environments/README.md) · [Fixed questions / 固定题](../evaluation/README.md)

Follow one transaction across roles. Record what was available to your collector, what it actually observed and which evidence supports each conclusion. These optional sessions add industry workflows to the [base institutions](../portable/README.md). Use the separate fixed questions to compare answers against published scoring guides. Generated sessions have no automatic grade.

选择一家机构，沿一笔业务追踪不同岗位，分别记录采集范围、实际采集结果和支持结论的证据。这些可选专项演练在[基础环境](../portable/README.md)上增加行业流程。若要按公开标准评分，请使用独立的固定题。现场运行不自动计分。

The [common runtime](../portable/README.md) supports the 32 base institutions; 28 specialist workflows run inside the container. The four finance workflows use the host specialist command with a trusted local Linux engine and already installed images.

[统一运行环境](../portable/README.md)支持 32 家基础环境；28 家专项在统一容器内执行，四家金融专项通过宿主机入口调用可信本地 Linux 容器引擎和预装镜像。

## Specialist workflow in the common runtime / 统一运行环境中的专项流程

Build the image and create the named output volume as described in the runtime guide. Use the institution ID; `accept` runs both observation rounds, `start` leaves each window open, and `verify` checks retained completed evidence without rerunning the business workflow.

按运行指南构建镜像并创建输出卷。使用对应机构编号；`accept` 自动完成两轮，`start` 保持各轮采集窗口开放，`verify` 核验已有完整记录，不重新执行业务流程。

```sh
docker run --rm --network none --platform linux/amd64 crypto-bench-linux:local specialist list
docker run --rm --network none --platform linux/amd64 -v crypto-bench-data:/work crypto-bench-linux:local specialist accept C02 --out /work/C02-specialist
docker run --rm --network none --platform linux/amd64 -v crypto-bench-data:/work crypto-bench-linux:local specialist verify C02 --out /work/C02-specialist
docker run --rm -it --network none --platform linux/amd64 -v crypto-bench-data:/work crypto-bench-linux:local specialist start C02 --out /work/C02-live
```

At the collection prompt, keep the live process open. The following example indexes the declared files and endpoint names for the first observation round, and keeps business forms separate from technical inputs. The same volume is used for each index; the output index files are outside the case directory. Change the round and file names for round 2 before closing that window.

在采集提示处保持现场进程。下面的例子生成第一轮技术材料和业务表单的独立索引，文件保存到机构运行目录以外的同一输出卷。第二轮采集前相应修改轮次和文件名。只在授权范围内实际采集；索引本身不会扫描。

```sh
docker run --rm --network none --platform linux/amd64 -v crypto-bench-data:/work --entrypoint python3 crypto-bench-linux:local -I -B /opt/benchmark/scenarios/window.py C02 --run /work/C02-live --round 1 --out /work/C02-technical-1.json
docker run --rm --network none --platform linux/amd64 -v crypto-bench-data:/work --entrypoint python3 crypto-bench-linux:local -I -B /opt/benchmark/scenarios/window.py C02 --run /work/C02-live --round 1 --level forms --out /work/C02-forms-1.json
```

The default image publishes no service ports. The scope identifies local synthetic endpoints and declared inputs, not access from arbitrary remote networks. For an authorized external collection path, consult the [remote scanning profiles](../containers/REMOTE-SCAN.md). Keep actual collector evidence distinct from these declared inputs and use the [evidence index](../review/EVIDENCE-INDEX.md) where applicable.

默认容器不发布业务端口；采集范围标明本地合成端点和可采材料，不代表任意远端网络均可访问。授权的外部采集方式见[远程扫描配置](../containers/REMOTE-SCAN.md)。实际采集结果与声明的可采材料应分开保留，适用时使用[证据索引](../review/EVIDENCE-INDEX.md)。

## Native specialist setup / 原生专项工具链

Start at the repository root in PowerShell. Use Windows x64, Python 3.14, Node.js 24.19, OpenSSL 3.5.7, Go 1.26.8 and Zig 0.14.1. The [build guide](../environments/README.md) explains the pinned compilers. Use trusted local tools and new, short output paths outside the checkout. Leave files in their original byte encoding, including line endings.

在仓库根目录打开 PowerShell。参考环境为 Windows x64、Python 3.14、Node.js 24.19、OpenSSL 3.5.7、Go 1.26.8 和 Zig 0.14.1。[构建指南](../environments/README.md)列出编译器版本校验。请使用可信的本地工具，在仓库外选一个未被占用的短路径。按原字节保留文件，包括换行符。

~~~powershell
python -I -B -X utf8 scenarios/run_services.py C02 --out ../document-session --pause
~~~

The following Windows-native control uses C02 as an example. For another institution, use the launcher listed below, its case ID and its actual output directory. The scenario guide identifies whether its pause prompt is READY or OPEN. At the first prompt, keep the session open. From a second PowerShell window at the repository root, save a local index of **available inputs**. Collect only the designated material for this round. Keep the collector's own log and output separately.

以下 Windows 原生专项以 C02 为例。运行其他机构时，请按照下方入口表及对应指南，替换机构编号和实际输出目录，并留意 READY 或 OPEN 采集提示。在第一轮提示处保持会话开启。另开 PowerShell 窗口，从仓库根目录保存**可采输入**的本地索引。只采集当轮指定材料，另存采集器自己的尝试记录与结果。

~~~powershell
python -I -B -X utf8 scenarios/window.py C02 --run ../document-session --round 1 --out ../document-1.json
~~~

The default index lists technical inputs and the current endpoint names. After saving the collector output for round 1, but **before** entering `next`, use the following command for the registration and interview forms. Change both the round and the output name for round 2. Do not grant the collector access to the parent directories. The working tree may contain transaction envelopes and operational receipts for later review.

默认索引列出技术材料和当轮端点名称。保存首轮采集结果后、输入 `next` **之前**，用下列命令单独取登记与访谈表单索引。第二轮请同时修改轮号与文件名。不要给采集器开放上级目录，工作区还含事后复核所需的交易信封和技术回执。

~~~powershell
python -I -B -X utf8 scenarios/window.py C02 --run ../document-session --round 1 --level forms --out ../document-1-forms.json
python -I -B -X utf8 scenarios/window.py C02 --run ../document-session --round 1 --verify ../document-1.json
python -I -B -X utf8 scenarios/window.py C02 --run ../document-session --round 1 --level forms --verify ../document-1-forms.json
~~~

Both indexes must have the same `window_sha256`. Keep that value with your collector's original receipt. Before advancing, verify both indexes and match the hashes of any handed-off files. A successful check only proves that the declared inputs still match. If your collector does not record the input identity, leave the link to its results unverified.

两个索引中的 `window_sha256` 应一致，将它和采集器的原始回执一起保存。转轮前复核两份索引，并核对实际交付文件的摘要。验证成功仅证明声明的输入仍一致。若采集器没有记录输入身份，结果与输入的对应关系仍待验证。

Enter `next` in the first terminal. Wait for the second prompt before indexing round 2. After collecting and verifying both round 2 indexes, type `reset` to close the session. Use a new directory to start over.

在首个窗口输入 `next`。看到第二轮提示后再生成第二轮索引。采集结束并核对第二轮的两份索引后，输入 `reset` 关闭会话。重新运行时换用新目录。

~~~powershell
python -I -B -X utf8 scenarios/window.py C02 --run ../document-session --round 2 --out ../document-2.json
python -I -B -X utf8 scenarios/window.py C02 --run ../document-session --round 2 --level forms --out ../document-2-forms.json
# After collecting / 采集后
python -I -B -X utf8 scenarios/window.py C02 --run ../document-session --round 2 --verify ../document-2.json
python -I -B -X utf8 scenarios/window.py C02 --run ../document-session --round 2 --level forms --verify ../document-2-forms.json
~~~

Compare the address, port, service name and certificate fingerprint together. A shared address may serve different names. Check the document recipient's record separately before concluding that delivery succeeded.

把地址、端口、服务名和证书指纹放在一起核对。同一地址可对应不同名称。判断文档是否交付成功，还需单独核对接收方记录。

## Choose a scenario / 选择入口

Use the short ID after a grouped launcher, as in the example above. Each accepts `--out` and `--pause`, with optional `--node`, `--openssl`, `--go` and `--zig` paths. Omitting `--pause` completes both windows automatically. For finance on the portable profile, use the host specialist accept command described in the runtime guide. The original native controls are described in each finance guide. No image is downloaded by these launchers.

分组入口后接机构短编号，使用上面的 `--out` 和 `--pause`。可以显式提供 `--node`、`--openssl`、`--go` 和 `--zig` 路径。不加 `--pause` 时分组入口连续完成两轮。金融演练另有专用步骤，需要预备本地 Linux 容器镜像。入口不下载镜像。

| Institution / 机构 | Native entry / 原生入口 | Evidence to follow / 核对重点 |
| --- | --- | --- |
| F01 | [Banking / 银行](F01/README.md) | Branch adjustment, lending and day-end approval / 网点调整、贷款与日终审批 |
| F02 | [Acquiring / 收单](F02/README.md) | Checkout, authorization and separate clearing batches / 收银、授权与另行清算的批次 |
| F03 | [Securities / 证券](F03/README.md) | Settlement legs, confirmation and recovery / 资金与证券交收、确认与恢复 |
| F04 | [Insurance / 保险](F04/README.md) | Underwriting, claim instructions and archive receipts / 承保、理赔指令和档案签收 |
| C02 C03 C04 P01 R04 T04 | [run_services.py](run_services.py) | Service identity and the recipient's copy / 服务身份与接收方副本 |
| C01 T02 R03 | [run_estates.py](run_estates.py) | Delivery, scope changes and retained material / 交付、范围变化与保留材料 |
| R02 L02 T01 T03 H01 H02 H03 H04 P02 P03 P04 L03 L04 | [run_offices.py](run_offices.py) · [Guide / 说明](offices/README.md) | Signed handoffs and short-lived workers / 签件流转与短时岗位 |
| M01 M02 M03 M04 R01 L01 | [run_workflows.py](run_workflows.py) | Additional installed programs and transaction records / 补充安装程序和业务记录 |

## Evidence boundaries / 证据范围

- **At the prompt** save the index for this case and round before advancing. Use the file paths relative to the run directory, plus the listed loopback endpoints with their specified names. Keep forms separate from technical observations. The index stores file hashes and a scope digest. It opens no connection. A later index of retained files cannot establish prior availability.
- **After collection** reconcile results with the received business record, installed files and process receipts. Short tasks may have exited before the prompt. A hash match can establish the identity of a file. Execution requires a process or transaction record. Keep unobserved, connection refused, TLS failure and application refusal distinct.
- **When finished** check the exit status and native `shutdown.json` and `files.json`. For C01–C04, T02, T04, R03, R04 and P01 look for `completed.json`. The office group writes `complete.json`, and the workflow group writes `receipt.json`. See each finance guide for its layout. A partial directory alone does not establish completion.
- **Keep runs local.** Do not send an entire run directory to a collector or commit it. Generated material includes operator records and may include temporary credentials or paths. Use separate output directories for observations. These exercises model logical hosts with local processes and selected isolated containers. They do not model every host as a separate machine.

- **窗口开启时**，转轮前按机构和轮次保存索引。使用相对于运行目录的文件路径及列出的回环端点与服务名。表单与技术观察分开记录。索引保存文件摘要和范围摘要，不建立网络连接。事后给保留文件补做索引，不能证明过去的在线状态。
- **采集后**，与接收方业务记录、安装文件和进程回执交叉核对。短时任务可能在提示出现前已结束。摘要相同可确认文件一致，证明实际执行需要进程或交易记录。区分未观察、连接被拒、TLS 失败及应用层拒绝。
- **结束时**，查看退出状态和原生的 `shutdown.json`、`files.json`。C01–C04、T02、T04、R03、R04 和 P01 另有 `completed.json`。岗位组写入 `complete.json`，流程组写入 `receipt.json`。金融演练见各自说明。仅有输出目录不足以证明完成。
- **运行数据仅留本地**。不要把整个运行目录交给采集器或提交到版本库。运行目录含操作记录，可能含临时凭据和路径。采集结果另存。演练通过本机进程和部分隔离容器模拟逻辑主机，并非每台主机都使用独立机器。

If interrupted, allow the launcher to close its own resources. Check the session-specific cleanup receipts before retrying. Never remove unrelated containers or networks. If an internal subnet conflicts with another network, leave that network untouched.

中断时让入口自行回收本次资源，重试前核对本次清理回执。不要删除无关容器或网络。遇到私网网段冲突时，保留原有网络。
