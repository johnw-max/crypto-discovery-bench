# 密码资产发现基准

[English](README.md) · [机构目录](DIRECTORY.md) · [评分说明](evaluation/GUIDE.zh.md) · [按行业选机构](#按行业选机构) · [Sample Bank 教学参考](docs/reference/SampleBank.ZH-CN.md)

在 **8 个行业的 32 家模拟机构**中，追踪证书从文件到在线服务的变化，核对编译程序与源码的关系，判断签名记录究竟能证明哪些操作。每家机构都配有可运行的两轮环境，以及一套独立的固定材料和 6 道题。

| 目标 | 入口 | 所需条件 |
| --- | --- | --- |
| 跨系统追踪一笔业务 | [双轮演练](scenarios/README.md) · [按机构选择入口](DIRECTORY.md) | Windows x64。四家金融机构的扩展演练另需本地 Linux 容器引擎。 |
| 在运行中的机构采集 | [本地环境](environments/README.md) · [可选的 Linux 容器环境](containers/README.md) | 下文列出的 Windows x64 工具链。容器实验另需本地 Docker 引擎。 |
| 作答并评阅 192 道题 | [离线评测](evaluation/GUIDE.zh.md) | Python 3.10 及以上版本，仅用标准库 |
| 验证签名交接记录 | [证据复核](review/README.md) | Node.js 24 和一次完整的本地运行记录 |
| 测试记录冲突或到达顺序变化 | [离线实验](variants/README.md) | Node.js 24，无需构建或已有运行记录 |

以下命令均从仓库根目录执行。示例使用同一家分区协作文档平台，运行环境编号为 `C02`，固定题编号为 `software02`。[机构目录](DIRECTORY.md)列出全部对应关系。题目和主要材料使用中文。

<a id="先看一家"></a>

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

## 按行业选机构

下列指南使用本仓库的登记名称和字段。每家有两种入口。基础环境用于观察服务和文件，跨系统演练加入行业任务。离线固定题使用另一套编号。

![题库结构](docs/assets/structure.en.svg)

[Sample Bank · 独立教学参考](docs/reference/SampleBank.ZH-CN.md) 用银行电子渠道说明登记、交付和运行观察的区别，不计入 32 家。

### 金融支付

| 机构与技术指南 | 业务与材料 |
|---|---|
| [合并过渡期银行 (F01)](docs/institutions/F01/F01.ZH-CN.md) | 银行按批号整理日终结算通知，报送岗核对结账回执的核验状态和结算响应。 |
| [多渠道收单机构 (F02)](docs/institutions/F02/F02.ZH-CN.md) | 收单机构受理多类商户交易并转发回调，按队列核对回执与清算批次。 |
| [双腿证券交割机构 (F03)](docs/institutions/F03/F03.ZH-CN.md) | 证券机构协调证券交收，按截止时间核对资金与托管两侧提交的交收记录。 |
| [保险承保与理赔机构 (F04)](docs/institutions/F04/F04.ZH-CN.md) | 保险机构为理赔申请提供签署服务，按文档引用把签署记录与对应理赔件关联起来。 |

### 云与企业软件

| 机构与技术指南 | 业务与材料 |
|---|---|
| [多渠道软件发行方 (C01)](docs/institutions/C01/C01.ZH-CN.md) | 发行团队维护归档清单并同步镜像，客户端按清单执行恢复安装并留存安装记录。 |
| [分区协作文档平台 (C02)](docs/institutions/C02/C02.ZH-CN.md) | 协作平台按租户权限管理区域文档，日常操作更新版本指针并留存文档读取记录。 |
| [跨机构身份联邦服务 (C03)](docs/institutions/C03/C03.ZH-CN.md) | 身份服务签发员工声明供多应用查验，可对照工作站缓存和应用回执。 |
| [分区监管文件托管服务 (C04)](docs/institutions/C04/C04.ZH-CN.md) | 报送团队经地区网关提交监管文件，投递桥核对格式版本、选择地区路由并登记派送。 |

### 电信

| 机构与技术指南 | 业务与材料 |
|---|---|
| [光纤接入与批发互联运营商 (T01)](docs/institutions/T01/T01.ZH-CN.md) | 接入运维团队按区域策略向网关下发配置，将下发动作与对应线路的开通记录对齐。 |
| [跨网漫游互联结算服务商 (T02)](docs/institutions/T02/T02.ZH-CN.md) | 漫游清分团队归集通话明细并编成清分批次，再逐批核对合作运营商返回的对端确认。 |
| [企业专网托管运营商 (T03)](docs/institutions/T03/T03.ZH-CN.md) | 专网运维记录终端设备操作并配合仓库核对，同时把终端用量记入对应账目留查。 |
| [双区移动数据运营商 (T04)](docs/institutions/T04/T04.ZH-CN.md) | 移动网络团队汇总区域切换批次中的会话记录，与对端记录比对后用于后续计费核算。 |

### 制造能源

| 机构与技术指南 | 业务与材料 |
|---|---|
| [双线精密零件制造厂 (M01)](docs/institutions/M01/M01.ZH-CN.md) | 零件厂车间从量具工位采集测量数据，把首件记录录入并与质量台账逐项对齐。 |
| [分组电力计量结算机构 (M02)](docs/institutions/M02/M02.ZH-CN.md) | 电力计量团队归集逐表读数，按周期核对表计数据并形成结算记录。 |
| [双线化验与交付登记工厂 (M03)](docs/institutions/M03/M03.ZH-CN.md) | 材料试验室签发试验报告，核对报告的时间凭证和交付登记。 |
| [灵活容量聚合申报机构 (M04)](docs/institutions/M04/M04.ZH-CN.md) | 聚合商受理各参与方的分时段申报，查验供应方凭证并归档各时段申报记录。 |

### 医疗

| 机构与技术指南 | 业务与材料 |
|---|---|
| [多院区预约服务中心 (H01)](docs/institutions/H01/H01.ZH-CN.md) | 多院区门诊中心受理读卡报到和改约，各院区对照容量名册记录预约变更。 |
| [医疗数字档案保管机构 (H02)](docs/institutions/H02/H02.ZH-CN.md) | 档案中心将分卷清册交给离线介质核读岗，按副本和修订号核对读取记录。 |
| [跨地区参保资格服务处 (H03)](docs/institutions/H03/H03.ZH-CN.md) | 医保经办方受理跨区资格查询，对照名册快照核验参保状态并留存对端返回的回执。 |
| [区域医疗转介协作中心 (H04)](docs/institutions/H04/H04.ZH-CN.md) | 转诊中心按地区和版本交接转诊记录，用登记序号串联各阶段留下的交接日志。 |

### 公共服务

| 机构与技术指南 | 业务与材料 |
|---|---|
| [区域许可服务机构 (P01)](docs/institutions/P01/P01.ZH-CN.md) | 许可管理方签发地区许可并发布撤销清单，核查人员依据清单在离线环境执行核验。 |
| [公共档案利用机构 (P02)](docs/institutions/P02/P02.ZH-CN.md) | 公共档案馆受理公众查档申请并作出调阅决定，在复制登记簿中记录获准复制的材料。 |
| [公共图书馆联合调拨中心 (P03)](docs/institutions/P03/P03.ZH-CN.md) | 馆际调拨岗为取书馆签发凭证，预约岗按馆藏件、修订号与撤销回执核对。 |
| [公共交易材料受理中心 (P04)](docs/institutions/P04/P04.ZH-CN.md) | 采购部门在递交时段内受理投标文件并执行封存，同时向投标方出具对应递交回执。 |

### 零售平台

| 机构与技术指南 | 业务与材料 |
|---|---|
| [商户分账与渠道清分平台 (R01)](docs/institutions/R01/R01.ZH-CN.md) | 日账将商户分成与负项送交签批，复核人员按批次比对明细和接收岗记录。 |
| [离线活动券连锁门店 (R02)](docs/institutions/R02/R02.ZH-CN.md) | 零售门店在离线状态下收取并记录凭券，随后汇总至区域对账环节核对核销明细。 |
| [生鲜跨区履约网络 (R03)](docs/institutions/R03/R03.ZH-CN.md) | 生鲜履约团队跨仓预留库存并签发放行单，仓储与配送按放行时段核对交接。 |
| [藏品售后与第三方鉴定平台 (R04)](docs/institutions/R04/R04.ZH-CN.md) | 退货专员登记藏品退货并跟进鉴定报告，以对象标识对齐鉴定结论与仓库保管记录。 |

### 物流交通

| 机构与技术指南 | 业务与材料 |
|---|---|
| [多承运人提单交接代理 (L01)](docs/institutions/L01/L01.ZH-CN.md) | 出单岗按承运人登记提单，单据核对岗逐票匹配签发记录和接管回执。 |
| [花材周转箱履约网络 (L02)](docs/institutions/L02/L02.ZH-CN.md) | 冷链运营方收集运输途中记录仪上传的温度数据，核对箱封信息并与门店签收单逐段比对。 |
| [跨站联程客票清分机构 (L03)](docs/institutions/L03/L03.ZH-CN.md) | 清分团队对照票版汇总乘车账目，按各站报送时点核对分站提交的清分数据。 |
| [双区转运日结中心 (L04)](docs/institutions/L04/L04.ZH-CN.md) | 西区将分件清单交给合票岗，与东区记录和登记回单核对。 |

## 如何读这些材料

图中的文件名和软件发行流程用于说明材料之间的关系。实际名称、可见范围与执行路径以每家指南链接的原件为准。

![材料类别](docs/assets/materials.en.svg)

![软件分发示意](docs/assets/software-distribution.en.svg)

![两轮观察](docs/assets/workflow.en.svg)

## 适用范围

全部材料均为合成数据。文件存在、库链接、TLS 响应和交易完成所支持的结论各不相同。未观察到的操作应保留为未知。硬件清单仅供模拟。仓库不含采集产品或模型客户端。离线得分不能衡量现场采集覆盖率。

[来源与署名](DIRECTORY.md#provenance) · [代码采用 MIT 许可](LICENSE-CODE) · [数据与文档采用 CC BY 4.0 许可](LICENSE-DATA.md)
