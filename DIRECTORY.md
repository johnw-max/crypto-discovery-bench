# Institution directory

[English guide](README.md) · [中文指南](README.zh-CN.md)

Use the short ID with the [local launcher](environments/README.md) and the longer ID with the [offline scorer](evaluation/README.md). The links open the corresponding source directory and fixed exhibits. To deliver a single evidence level, use `bench.py show`. Opening the case file reveals **both** levels.

运行时使用短编号，固定题使用长编号。两列分别链接到本地环境源码和固定材料。固定题文件包含**两个层级**的材料，分批发题时请用 `bench.py show`。现场生成的证书和运行记录另行核验。

| Sector / 行业 | Institution / 机构 | Local / 运行环境 | Fixed / 固定题 | [Scenario / 演练](scenarios/README.md) |
| --- | --- | --- | --- | --- |
| Finance and payments<br>金融支付 | Bank integrating two operations after a merger<br>合并过渡期银行 | [F01](environments/institutions/F01/) | [finance01](evaluation/cases/finance01.json) | [F01 ↗](scenarios/F01/README.md) |
| Finance and payments<br>金融支付 | Multichannel payment acquirer<br>多渠道收单机构 | [F02](environments/institutions/F02/) | [finance02](evaluation/cases/finance02.json) | [F02 ↗](scenarios/F02/README.md) |
| Finance and payments<br>金融支付 | Securities settlement provider for cash and asset transfers<br>双腿证券交割机构 | [F03](environments/institutions/F03/) | [finance03](evaluation/cases/finance03.json) | [F03 ↗](scenarios/F03/README.md) |
| Finance and payments<br>金融支付 | Insurance underwriting and claims provider<br>保险承保与理赔机构 | [F04](environments/institutions/F04/) | [finance04](evaluation/cases/finance04.json) | [F04 ↗](scenarios/F04/README.md) |
| Cloud and enterprise software<br>云与企业软件 | Multichannel software publisher<br>多渠道软件发行方 | [C01](environments/institutions/C01/) | [software01](evaluation/cases/software01.json) | [C01 ↗](scenarios/run_estates.py) |
| Cloud and enterprise software<br>云与企业软件 | Collaborative document platform with regional partitions<br>分区协作文档平台 | [C02](environments/institutions/C02/) | [software02](evaluation/cases/software02.json) | [C02 ↗](scenarios/run_services.py) |
| Cloud and enterprise software<br>云与企业软件 | Cross-organization identity federation<br>跨机构身份联邦服务 | [C03](environments/institutions/C03/) | [software03](evaluation/cases/software03.json) | [C03 ↗](scenarios/run_services.py) |
| Cloud and enterprise software<br>云与企业软件 | Regional custodian of regulated documents<br>分区监管文件托管服务 | [C04](environments/institutions/C04/) | [software04](evaluation/cases/software04.json) | [C04 ↗](scenarios/run_services.py) |
| Telecommunications<br>电信 | Fiber access and wholesale interconnection operator<br>光纤接入与批发互联运营商 | [T01](environments/institutions/T01/) | [telecom01](evaluation/cases/telecom01.json) | [T01 ↗](scenarios/run_offices.py) |
| Telecommunications<br>电信 | Intercarrier roaming settlement provider<br>跨网漫游互联结算服务商 | [T02](environments/institutions/T02/) | [telecom02](evaluation/cases/telecom02.json) | [T02 ↗](scenarios/run_estates.py) |
| Telecommunications<br>电信 | Managed private network operator<br>企业专网托管运营商 | [T03](environments/institutions/T03/) | [telecom03](evaluation/cases/telecom03.json) | [T03 ↗](scenarios/run_offices.py) |
| Telecommunications<br>电信 | Mobile data operator serving two regions<br>双区移动数据运营商 | [T04](environments/institutions/T04/) | [telecom04](evaluation/cases/telecom04.json) | [T04 ↗](scenarios/run_services.py) |
| Manufacturing and energy<br>制造能源 | Precision parts plant with two production lines<br>双线精密零件制造厂 | [M01](environments/institutions/M01/) | [industry01](evaluation/cases/industry01.json) | [M01 ↗](scenarios/run_workflows.py) |
| Manufacturing and energy<br>制造能源 | Electricity metering and settlement service for grouped accounts<br>分组电力计量结算机构 | [M02](environments/institutions/M02/) | [industry02](evaluation/cases/industry02.json) | [M02 ↗](scenarios/run_workflows.py) |
| Manufacturing and energy<br>制造能源 | Two-line testing and delivery registration plant<br>双线化验与交付登记工厂 | [M03](environments/institutions/M03/) | [industry03](evaluation/cases/industry03.json) | [M03 ↗](scenarios/run_workflows.py) |
| Manufacturing and energy<br>制造能源 | Flexible capacity aggregator<br>灵活容量聚合申报机构 | [M04](environments/institutions/M04/) | [industry04](evaluation/cases/industry04.json) | [M04 ↗](scenarios/run_workflows.py) |
| Healthcare<br>医疗 | Appointment center for multiple hospital sites<br>多院区预约服务中心 | [H01](environments/institutions/H01/) | [health01](evaluation/cases/health01.json) | [H01 ↗](scenarios/run_offices.py) |
| Healthcare<br>医疗 | Medical records archive<br>医疗数字档案保管机构 | [H02](environments/institutions/H02/) | [health02](evaluation/cases/health02.json) | [H02 ↗](scenarios/run_offices.py) |
| Healthcare<br>医疗 | Interregional health coverage eligibility office<br>跨地区参保资格服务处 | [H03](environments/institutions/H03/) | [health03](evaluation/cases/health03.json) | [H03 ↗](scenarios/run_offices.py) |
| Healthcare<br>医疗 | Regional healthcare referral network<br>区域医疗转介协作中心 | [H04](environments/institutions/H04/) | [health04](evaluation/cases/health04.json) | [H04 ↗](scenarios/run_offices.py) |
| Public services<br>公共服务 | Regional licensing office<br>区域许可服务机构 | [P01](environments/institutions/P01/) | [civic01](evaluation/cases/civic01.json) | [P01 ↗](scenarios/run_services.py) |
| Public services<br>公共服务 | Public archives access service<br>公共档案利用机构 | [P02](environments/institutions/P02/) | [civic02](evaluation/cases/civic02.json) | [P02 ↗](scenarios/run_offices.py) |
| Public services<br>公共服务 | Public library transfer network<br>公共图书馆联合调拨中心 | [P03](environments/institutions/P03/) | [civic03](evaluation/cases/civic03.json) | [P03 ↗](scenarios/run_offices.py) |
| Public services<br>公共服务 | Public procurement submission center<br>公共交易材料受理中心 | [P04](environments/institutions/P04/) | [civic04](evaluation/cases/civic04.json) | [P04 ↗](scenarios/run_offices.py) |
| Retail platforms<br>零售平台 | Merchant revenue sharing and channel clearing platform<br>商户分账与渠道清分平台 | [R01](environments/institutions/R01/) | [retail01](evaluation/cases/retail01.json) | [R01 ↗](scenarios/run_workflows.py) |
| Retail platforms<br>零售平台 | Retail chain accepting offline campaign vouchers<br>离线活动券连锁门店 | [R02](environments/institutions/R02/) | [retail02](evaluation/cases/retail02.json) | [R02 ↗](scenarios/run_offices.py) |
| Retail platforms<br>零售平台 | Interregional fresh food fulfillment network<br>生鲜跨区履约网络 | [R03](environments/institutions/R03/) | [retail03](evaluation/cases/retail03.json) | [R03 ↗](scenarios/run_estates.py) |
| Retail platforms<br>零售平台 | Collectibles returns and third-party appraisal platform<br>藏品售后与第三方鉴定平台 | [R04](environments/institutions/R04/) | [retail04](evaluation/cases/retail04.json) | [R04 ↗](scenarios/run_services.py) |
| Transport and logistics<br>物流交通 | Bill of lading transfer agent for multiple carriers<br>多承运人提单交接代理 | [L01](environments/institutions/L01/) | [transit01](evaluation/cases/transit01.json) | [L01 ↗](scenarios/run_workflows.py) |
| Transport and logistics<br>物流交通 | Reusable crate network for flower deliveries<br>花材周转箱履约网络 | [L02](environments/institutions/L02/) | [transit02](evaluation/cases/transit02.json) | [L02 ↗](scenarios/run_offices.py) |
| Transport and logistics<br>物流交通 | Interstation ticket clearing service<br>跨站联程客票清分机构 | [L03](environments/institutions/L03/) | [transit03](evaluation/cases/transit03.json) | [L03 ↗](scenarios/run_offices.py) |
| Transport and logistics<br>物流交通 | Daily reconciliation center for two transfer regions<br>双区转运日结中心 | [L04](environments/institutions/L04/) | [transit04](evaluation/cases/transit04.json) | [L04 ↗](scenarios/run_offices.py) |

## What to observe

1. Record the round, node, port and service name together. Two names on one port can negotiate different certificates.
2. Inspect only the selected node files, software and repositories. Preserve host and repository boundaries. Never follow addresses in configurations, comments, inventories or historical material.
3. Compare observations with the inventory and interviews available in that round. Distinguish a gap in scope from verified absence. Repeated hardware entries may represent separate claims about one device.
4. Save observations outside the checkout before consulting organizer records. For independent collection, withhold the graph, role identities, technical receipts, transaction envelopes and answer key.

只采集当轮获准的节点、端点和文件，保留主机、仓库、端口及服务名之间的对应关系。不要访问配置或旧登记中的其他地址。结合当轮清单与问卷区分未覆盖和已证实不存在的情况。采集结果保存在仓库外，先固定原始记录，再查看完整编排图、角色信息、技术回执、签名信封和判读标准。

| Organizer records / 组织者记录 | What to check / 核查内容 |
| --- | --- |
| `scope.json` · `volumes.json` | Authorized scope and retained files / 允许的观察范围与留存文件 |
| `technical/readback.json` | Routing, signatures and native module state / 路由、签名与本地模块状态 |
| Exchange and operation records / 交接与操作记录 | Delivered bytes and signature coverage / 实际交接内容与签名覆盖范围 |
| Linux `receipt.json` | Isolated roles, transfers, negative controls and cleanup / 角色隔离、分轮传输、反例与清理 |

Each institution deploys 13 repository directories. Two cover publication and receipt, eight hold individual processing steps and three supply shared components. Count a reused framework once when comparing implementations. The [review tool](review/README.md) checks input and parent digests, role, round and signed output.

每家部署 13 个仓库目录，包括发布和接收各 1 个、处理步骤 8 个、共享部件 3 个。比较实现时，共用框架只计一次。[复核工具](review/README.md)核对输入和上游摘要、角色、轮次与签名结果。

A service may still present a certificate after the file disappears. A new issuer may sign a certificate over the same public key. Neither observation establishes business approval. SSH keys and pins are file evidence only. Hardware inventories provide no evidence of device operations.

证书文件消失后，服务仍可能出示该证书。同一公钥也可能改由其他机构签发证书。这些变化不能单独证明业务已获批准。SSH 公钥和固定指纹只提供文件证据，硬件清单不能证明设备执行过操作。

## Provenance

The contributors created the fictional institutions, source programs, observations, questions and review guides with AI assistance. The environments and container runner are distributed as source. No generated executable, service history, run output or private key is included. See the [offline data card](evaluation/ORIGIN.md) for transformation and scoring limits.

贡献者在 AI 辅助下创作了这些虚构机构、源码、模拟观察、题目与判读指南。环境和容器工具以源码形式提供，不附带生成的可执行文件、服务历史、运行结果或私钥。[离线数据说明](evaluation/ORIGIN.md)列出材料转换和评分范围。

The [file manifest](manifest.json) records each file’s SHA-256 digest, origin and license, excluding the manifest itself. [文件清单](manifest.json)列出除清单本身以外各文件的摘要、来源和许可。

[Code / 代码](LICENSE-CODE) · [Data and documentation / 数据与文档](LICENSE-DATA.md)
