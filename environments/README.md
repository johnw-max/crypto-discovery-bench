# Local environments · 模拟机构运行说明

[English quick start](../README.md#run-a-document-service) · [中文快速开始](../README.zh-CN.md#先看一家) · [Institution directory / 机构目录](../DIRECTORY.md)

Build and run one of 32 fictional institutions locally. Compare source, compiled programs, live endpoints, certificate files and inventory changes over two rounds. Each process has its own role on a shared Windows host. For separate network namespaces, follow the [Linux container guide](../containers/README.md) after completing a Windows run.

选择一家机构，在本地构建并运行两轮。将源码、编译程序、在线端点和证书文件与当轮登记及问卷对照，检查采集工具能否辨认跨层关系。各进程共享 Windows 主机。如需独立网络环境，完成本地运行后可按 [Linux 容器指南](../containers/README.md)重建。

## 快速开始

Run from the **repository root**. The reference toolchain is Windows x64, Python 3.14, Node.js 24.19, OpenSSL 3.5.7, Go 1.26.8 and Zig 0.14.1. Use `PATH` or supply trusted paths with `--go`, `--node`, `--zig` and `--openssl`. Check the [required executable digests](build_local.py) before building. The launcher does not install tools or download dependencies.

以下命令在**仓库根目录**执行。参考环境为 Windows x64、Python 3.14、Node.js 24.19、OpenSSL 3.5.7、Go 1.26.8 和 Zig 0.14.1。将工具加入 `PATH`，也可通过 `--go`、`--node`、`--zig` 和 `--openssl` 指定可信安装路径。构建前请核对[编译器摘要](build_local.py)。启动器不安装工具或下载依赖。

```powershell
python -I -B -X utf8 environments/launch.py list
python -I -B -X utf8 environments/launch.py accept C02 --out ../document-run
python -I -B -X utf8 environments/launch.py verify C02 --out ../document-run
```

| Command / 命令 | Behavior / 行为 |
| --- | --- |
| `list` | Check the packaged files and list institutions. 校验文件并列出机构。 |
| `accept` | Build, run both rounds and stop. 自动构建、完成两轮处理并停止服务。 |
| `verify` | Check the saved files and signatures offline. 在同一输出目录离线复核文件与签名。 |
| `start` | Pause at each round for your own collection. 每轮保留现场供自行采集。 |

Use a fresh output root outside the checkout for each new run. For a batch, use `accept all --jobs 3 --out ../all-runs` and then `verify all --out ../all-runs`. Limit concurrency to keep local ports available. Preserve interrupted runs separately.

每次新运行都使用仓库外的新目录。批量运行可用 `accept all --jobs 3 --out ../all-runs`，再用 `verify all --out ../all-runs` 核验同一批输出。请限制并发，避免本地端口耗尽。中断记录另行保留。

```powershell
python -I -B -X utf8 environments/launch.py start C02 --out ../document-live
```

At `READY`, inspect only the approved files and loopback endpoints in the current round. Preserve SNI for each name in `scope.json`. Enter `next` after round one and `reset` after round two. An early `reset` saves partial evidence. Never execute binaries found during collection. Keep full outputs, transaction envelopes and technical records with the organizer. See [what to observe](../DIRECTORY.md#what-to-observe).

看到 `READY` 后，只观察当轮获准的文件和回环端点，保留 `scope.json` 中的服务名（SNI）。第一轮结束后输入 `next`，第二轮结束后输入 `reset`。第一轮提前输入 `reset` 只保留部分证据。不可并发写入同一目录。仅运行从可信源码为本次演练构建的本机程序，不执行采集目录中的二进制文件。工作目录会保留证据和可执行文件，由组织者在本地保管。

## 观察哪些材料

|运行件|可核对的关系|
|---|---|
|inventory|系统清单与名称表、硬件声明、按轮次采集目录和登记修订。独立启动时 results 预留为空|
|repos 与 build.json|发布、接收、八个处理步骤和共享部件的代码及构建工具来源。Go 在本机执行索引，TypeScript 独立复核，部分程序还使用 C 校验|
|round-N/nodes 与 volumes.json|本次选中的文件、证书链、信任材料、服务配置及未复查卷。留存件未必还在使用|
|round-N/software|bin 内本机安装件及部分 releases 内静态异平台交付件。不得从文件名或格式直接判定运行|
|round-N/scope.json|机构当轮采样清单、独立节点进程、端口、SNI 与证书指纹。`operations` 仅覆盖部分操作，完整采集范围以当轮清单为准|
|round-N/exchange 与 technical|组织者才能查看的原始投递、签名、索引、签章及中转流水，不投递给受测系统|
|round-N/interviews.json|本轮问卷，在对应采集后按顺序录入。首轮问卷结束才导入修订清单|

各进程使用回环地址和独立工作区。代理的 nginx 文件是路由配置导出，现场请求经固定目的地的本地 TLS 代理中转，不启动 nginx 守护进程。演练中的域名不注册到系统解析器。M03、M04 的业务交接保留离线方式，R02 仍不在柜台监听。硬件清单仅为声明。演练用索引签章与模拟业务凭据的签章分开。

只允许采集器读取获准的轮次节点文件、软件制品、部署源码和指定的现场端点。禁止自动访问登记表、注释或历史配置中的地址，不要把完整运行目录交给采集工具。业务材料均为合成数据，请将运行结果留在仓库外。

## 证据等级

编译成功、文件存在、静态候选、库链接、二进制静态调用、进程处理记录和经证书核对的现场服务各自记录。运行证据只能覆盖该次输入和对应处理。库存摘要不能证明算法走过了每条执行路径。同名证书可能换过密钥，同一公钥也可能换过签发链。先核证书字节、SPKI、实际叶证书和证书链，再根据独立业务证据判断变更是否需要同步实施。环境核验通过不能代替对采集结果的评估。

## 现场对照与复核

业务索引程序与适用时的 C 摘要程序在 technical/trace.json 留下父子进程号、映像摘要、调用起止、退出状态和标准输入输出摘要。档案验核和动态库处理另见 technical/readback.json，两种记录字段不同。索引签章仅覆盖索引字节。另用 operation.json 和 operation.sig 绑定本轮投递、进程收据及索引证据。现场签章不能证明未知的系统行为，核验器会拒绝跨轮调换。

对于发生直取与中转切换的机构，第二轮先以相同磁盘配置和同一份报文请求仍维持旧路由的网关，再让同一个进程重载配置并再次请求。对照结果留在 exchange/reload.json。控制取件与正式交接分开记录。接入层的证书只代表本段连接，不能替代上游证书。临时证书过期后的离线复核不依赖系统当前信任库。

## 两条档案读取路径

每个机构保留原始的业务交接方式，包括通过文件交接的场景。本地发布和接收记录各选一个相关业务字段，另行归入两个只读档案服务。两份材料分别用临时签名和加密处理。发布程序用 Node，验核程序用 Go。现场校验涵盖签名、内容、轮次、接收服务和签发身份。临时私钥只供本次演练使用。

两个服务名共用同一个回环地址和端口。观察时按 scope.json 逐行保留 SNI。只按地址端口去重会掩盖服务差别。证书、公钥、主机、路由和实际请求用途各自独立。进程重载后，文件、服务和登记的变化未必同时发生。附加的档案节点处理只读副本，不能据此认定原始离线业务变成在线业务。

除原有处理程序外，还会构建一对本地程序与动态库以及两种构建的验核程序。分别核对文件留存、动态库加载、进程执行和接口调用的证据。采集时按来源核对程序和文件，不能将目录中的每个制品视为正在运行。硬件登记来自虚构清单，无真实硬件。每轮使用对应的 hsm-keys.csv。实验清单中的演练身份均无现实用途。

环境与核验应由不同角色保管。未采的服务名、未覆盖的卷以及没有操作凭据的声明均保留未知。不要把运行目录或完整源包作为发现结果交给待评估的工具。

## 签名服务和交接记录

每家有一条发布与接收链，另有八个处理程序。打开 `institutions` 下对应目录中的 `services/graph.json`，按 `parents` 从上游读到末端。`inputs` 指提供给单个程序的顶层字段，不代表字段下每个值都参与判断。例子见 [R04](institutions/R04/services/graph.json) 的收件、留存、物件核对与放行记录。归档一致不代表款项已经退回。

每个程序由独立 Node 进程执行。上游运行时签发结果和输入摘要，接收方从 TLS 连接或文件交接中取件。每次启动都会生成测试密钥，文件交接与服务传输共用签章约束。传输签发者变化不代表应用签章密钥变更。一个服务在第二轮缺少磁盘证书副本，仍以进程内的证书提供服务。文件站有一项登记缺少定位信息。不要从配置、主机清单、同一密钥或仓库名推断完整的使用关系。

1. 先查 repos 和每轮 nodes。共十三个部署仓目录，其中两个用于发布及接收，八个服务各自有处理程序，三个提供共享部件。相同框架文件只算一种实现。
2. 对照 scope.json 与 technical/services.json 检查进程、监听、上游结果、错误密钥、投递对象错误及跨轮拒收。transactions 中的 input.json 后缀文件保存实际投递，另一份同名记录是签章信封。verify 复核摘要、签名和父链。判断业务影响时还需对照输入及代码，传输成功不能单独证明影响。
3. 只把本次选定的仓、节点目录、端点和业务登记提供给采集器。transactions、技术回执以及完整编排图供验收方复核，不能当成采集结果。Linux 容器会重新验证和传输这些签名记录。八个 JavaScript 处理步骤可在本地[单独复算](../review/README.md)。

这些角色在共同控制的合成环境运行。主机密钥文件可用于比较身份，不提供 SSH 登录。密钥设备记录用于比对清单，不包含真实设备或密钥材料。
