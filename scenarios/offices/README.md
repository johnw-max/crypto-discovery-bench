# Signed office workflows · 业务岗位签件演练

Use the [benchmark runtime](../../portable/README.md) for both the base institution and this specialist business workflow. The common Linux amd64 container runs the three-desk workflow; Windows-native controls are available separately for platform-specific evidence.

基础环境与本专项业务流程均通过[统一运行环境](../../portable/README.md)使用。统一 Linux amd64 容器运行三岗位业务交接；Windows 原生控制另用于相应平台专项证据。

Run a fictional institution twice within one local session. Each round verifies the signed source message and passes it through three successive short-lived office processes, each with its own temporary Ed25519 signing identity. Follow the evidence from an installed program to a business event and its downstream receipt. This extension does not run a scanner or issue a grade.

每次启动一家虚构机构，连续运行两轮。每轮核验源系统签件，再由三个短时业务进程依次处理，各自使用临时 Ed25519 签名身份。沿安装件、业务事件和下游回执核对实际证据。扩展本身不启动扫描器，也不给测试结果打分。

## Start · 启动

Build the common runtime image and create the output volume as described in the runtime guide, then choose an institution. The first command runs both rounds; the second leaves the live windows open.

按统一运行指南构建容器镜像并创建输出卷，选择机构。第一条自动完成双轮，第二条保留现场采集窗口。

```sh
docker run --rm --network none --platform linux/amd64 -v crypto-bench-data:/work crypto-bench-linux:local specialist accept R02 --out /work/R02-specialist
docker run --rm -it --network none --platform linux/amd64 -v crypto-bench-data:/work crypto-bench-linux:local specialist start L02 --out /work/L02-live
```

## Native Windows controls · 原生 Windows 控制

Use the [Windows x64 toolchain and pinned compilers](../../environments/README.md) from the repository root. Choose a new output directory on a local disk. Use a plain path without permission wildcards. The first example runs both rounds automatically. The second leaves each collection window open.

从仓库根目录使用[Windows x64 工具链与指定版本编译器](../../environments/README.md)。请选择本地磁盘上未使用的新目录，路径不要含通配符。第一条自动运行两轮，第二条在每轮开放采集窗口时暂停。

```powershell
python -I -B -X utf8 scenarios/run_offices.py R02 --out ../voucher-run
python -I -B -X utf8 scenarios/run_offices.py L02 --out ../crate-run --pause
```

Pass trusted executable paths using `--node`, `--go`, `--zig` or `--openssl` if they are unavailable on `PATH`. Use `--help` for the full interface. There is no tool installer or remote service. The launch process uses the local base in `environments/`.

若工具未加入 `PATH`，可用 `--node`、`--go`、`--zig` 和 `--openssl` 指定可信可执行文件。完整参数见 `--help`。本入口只使用本机的 `environments/`，不安装工具，不依赖远端服务。

## Sessions · 现场窗口

- At `OPEN`, use only the current `front-1/` or `front-2/`. The `collection/` subtree contains source and installation material. Submit `forms/` separately as registration and business records. `targets.json` lists only this window's synthetic loopback listeners. The addresses and ports expire when the window closes.
- 出现 `OPEN` 后，只使用当轮的 `front-1/` 或 `front-2/`。从 `collection/` 取源码与安装材料。将 `forms/` 作为登记和业务记录单独提交。`targets.json` 只列本窗口的本机合成回环端点。窗口关闭后端口和地址失效。
- Keep the input directories read-only. Store your own observations elsewhere. Enter `next` after round one and `reset` after round two. Enter `stop` at a prompt to end early. Reset closes this instance and keeps its output. Keep failed or stopped runs separate and start again with a fresh directory.
- 不要修改输入目录。将观察结果保存在另外的位置。第一轮结束输入 `next`，第二轮结束输入 `reset`。在提示时输入 `stop` 可提前结束。重置只关闭本次实例并保留输出。失败或中止的目录留作排查，重启时使用新目录。
- `complete.json` records local completion. An incomplete directory or `incomplete.json` does not establish success. The host shares one operating system. An installed file cannot establish use, and a short-lived office may already have exited when you start collecting.
- `complete.json` 记录本次本机流程完成。目录不完整或含 `incomplete.json` 均不能算成功。各进程共享一个操作系统。不能仅凭文件存在认定已调用，开始采集时短时业务岗可能已退出。

## Cases · 机构

| ID | Workflow | 业务链 |
| --- | --- | --- |
| R02 | Offline till → central reconciliation → dispute desk | 离线收银 → 中央核销 → 争议查询 |
| L02 | Crate temperature log → receiving slip → disposition | 周转箱温度记录 → 收货单 → 处置 |
| T01 | Activation receipt → service checks → dispatch | 开通回条 → 质量核查 → 派工 |
| T03 | Device assignment → warehouse inventory confirmation → monthly posting | 设备绑定 → 仓库库存确认 → 月结 |
| H01 | Ticket precheck → admission → capacity | 预约凭证预检 → 入场登记 → 容量管理 |
| H02 | Archive catalog → media readback → audit | 档案目录 → 介质核读 → 审核 |
| H03 | Local roster → district reply → follow-up | 当地名册 → 异地回条 → 待办 |
| H04 | Referral return → sequence check → outbox | 转介回执 → 序号核对 → 发件 |
| P02 | Access decision → custody registration → copy-proof draft | 访问审批 → 保管登记 → 副本凭证草稿 |
| P03 | Booking → cancellation → shelf allocation | 预约 → 取消申请 → 馆藏调配 |
| P04 | Receipt window → sealed custody → offline receipt registry | 递件签收 → 封存保管 → 离线回执登记 |
| L03 | Ticket edition → trip ledger → refund review | 票版 → 行程账 → 退票初核 |
| L04 | Two cargo counters → receipt register → daily close | 双区点货 → 回执登记 → 日结 |

## Local evidence · 本机复核

Keep `native/`, `offices/`, `work-*.json`, `index-*.json`, `enrollment-*.json` and logs outside the evaluated input. Each office receives a temporary signing identity. Check the public registration and the original bytes of the signed message. Read PEM files as bytes without automatic newline conversion. Verify the signed body before interpreting the statements inside it. An office signature authenticates its own message, with no implied approval of an entire batch. Check the other role's signature separately.

将 `native/`、`offices/`、`work-*.json`、`index-*.json`、`enrollment-*.json` 和日志留在评测输入之外。各岗使用临时签名身份。按本次登记的公开材料核实原始签件。以字节读取 PEM 文件，避免自动换行转换。先验签，再解释正文。岗位签名只认证该岗消息，不能外推整批获批。其他岗位的签认需另核。

When finished, retain only the records you need. After the launcher exits, you may remove the single output directory you created. No shared host or container cleanup is required.

入口退出后按需保留记录，可自行移除本次新建的输出目录。无需清理共享主机或其他容器。
