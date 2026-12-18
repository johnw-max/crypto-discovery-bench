# 密码资产发现基准

[English](README.md) · [机构目录](DIRECTORY.md) · [评分说明](evaluation/GUIDE.zh.md)

在 **8 个行业的 32 家模拟机构**中，追踪证书从文件到在线服务的变化，核对编译程序与源码的关系，判断签名记录究竟能证明哪些操作。每家机构都配有可运行的两轮环境，以及一套独立的固定材料和 6 道题。

| 目标 | 入口 | 所需条件 |
| --- | --- | --- |
| 跨系统追踪一笔业务 | [双轮演练](scenarios/README.md) · [按机构选择入口](DIRECTORY.md) | Windows x64。四家金融机构的扩展演练另需本地 Linux 容器引擎。 |
| 在运行中的机构采集 | [本地环境](environments/README.md) · [可选的 Linux 容器环境](containers/README.md) | 下文列出的 Windows x64 工具链。容器实验另需本地 Docker 引擎。 |
| 作答并评阅 192 道题 | [离线评测](evaluation/GUIDE.zh.md) | Python 3.10 及以上版本，仅用标准库 |
| 验证签名交接记录 | [证据复核](review/README.md) | Node.js 24 和一次完整的本地运行记录 |
| 测试记录冲突或到达顺序变化 | [离线实验](variants/README.md) | Node.js 24，无需构建或已有运行记录 |

以下命令均从仓库根目录执行。示例使用同一家分区协作文档平台，运行环境编号为 `C02`，固定题编号为 `software02`。[机构目录](DIRECTORY.md)列出全部对应关系。题目和主要材料使用中文。

## 运行文档服务

两个服务名共用一个 TLS 地址。采集工具能保留两个服务的身份吗？比较两轮证书的变化，再独立核对接收方是否接受了某次文档修订。

建议使用较短的检出路径，在仓库外选择全新的输出目录。Windows 参考环境使用 Python 3.14、Node.js 24.19、OpenSSL 3.5.7、Go 1.26.8 和 Zig 0.14.1。将工具加入 `PATH`，或按[本地指南](environments/README.md)指定可信的安装路径。构建器会核对 [Go 和 Zig 可执行文件的摘要](environments/build_local.py)。仓库不附带工具链，运行时也不会下载。

**先验证环境。** 以下命令构建程序、运行两轮、停止服务并核验留存证据。这个过程不会调用采集器。

```powershell
python -I -B -X utf8 environments/launch.py list
python -I -B -X utf8 environments/launch.py accept C02 --out ../document-run
python -I -B -X utf8 environments/launch.py verify C02 --out ../document-run
```

**再自行采集。** 另开一次运行，保留每轮的现场观察时间。

```powershell
python -I -B -X utf8 environments/launch.py start C02 --out ../document-live
```

每次看到 `READY`，只读取当轮获准的文件，只访问 `scope.json` 列出的回环端点，并保留请求的服务名（SNI）。第一轮结束后输入 `next`，第二轮结束后输入 `reset`。[组织者的核验材料](DIRECTORY.md#what-to-observe)应与采集输入分开保管。

如需隔离各主机，可用已完成的 Windows 运行记录[准备 Linux 容器](containers/README.md)。容器会生成新的传输凭据并交接已有的签名记录，不向宿主机发布端口。单家运行时添加 `--pause` 可在两轮分别停留观察。

## 不构建环境，直接答题

在固定题中，判断文档正文和恢复路径应如何登记。先保存第一份原答，再提供补充业务材料。

```powershell
python -B -X utf8 evaluation/bench.py validate
python -B -X utf8 evaluation/bench.py show software02 --level discovery
python -B -X utf8 evaluation/bench.py show software02 --level combined
```

第一份只问发现材料足以回答的问题。第二份加入业务证据，只问其余问题。全卷共 **54 + 138 = 192** 道题，覆盖资产盘点与归属、依赖、资产风险、系统风险、工程建议和迁移计划。

阅卷人将判断和引用的材料编号填入表格。[评分程序](evaluation/GUIDE.zh.md)按固定材料的公开判读标准核对这两项，缺答仍计入总题数。原答固定前请隔离判读标准。[8 份入门练习](evaluation/starter/README.md)单独计分。

## 追踪一次交接

本地运行结束后，重新计算两轮中 8 个处理步骤的结果，逐项与签名记录核对。

```powershell
node review/recompute.mjs C02 ../document-run
```

[复核指南](review/README.md)说明如何一并核查 Linux 回执。也可以单独[颠倒两份门店流水的到达顺序，或换入签名有效但属于另一事项的回函](variants/README.md)。

## 适用范围

全部材料均为合成数据。文件存在、库链接、TLS 响应和交易完成所支持的结论各不相同。未观察到的操作应保留为未知。硬件清单仅供模拟。仓库不含采集产品或模型客户端。离线得分不能衡量现场采集覆盖率。

[来源与署名](DIRECTORY.md#provenance) · [代码采用 MIT 许可](LICENSE-CODE) · [数据与文档采用 CC BY 4.0 许可](LICENSE-DATA.md)
