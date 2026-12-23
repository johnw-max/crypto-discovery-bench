# 离线评测

[English](README.md) · [机构目录](../DIRECTORY.md) · [数据格式与评分规则](FORMAT.md) · [独立证据索引](../review/EVIDENCE-INDEX.md)

主卷含 8 个行业、32 家模拟机构、254 个系统。每家六问，分别考察资产盘点与归属、依赖、资产风险、系统风险、工程建议和迁移计划。题面、证据和公开判读说明都用中文。

现场采集请参照[统一运行环境](../portable/README.md)。离线评测只使用本目录内的固定证据。

## 从一份题开始

以下命令在 `evaluation/` 目录运行，使用 Python 3.10 或更高版本，无需安装第三方库。评分示例选择与[样例表](examples/coding.csv)配套的 `finance01`。如要选择[首页](../README.zh-CN.md)示例中的文档平台题，请用 `show software02` 查看题面，用 `template --case software02` 生成新表。只交付指定层级的材料，不要把整个仓库交给答题者。

```console
python -B bench.py validate
python -B bench.py show finance01 --level discovery
```

只向答题者交付 discovery JSON，固定并保存原答。随后导出 combined JSON：

```console
python -B bench.py show finance01 --level combined
```

只交付该 JSON，并保存第二阶段的原答。两阶段原答固定后，由阅卷者生成评阅表或查看评分示例：

```console
python -B bench.py template --case finance01
python -B bench.py score examples/coding.csv --case finance01
```

第一份只含登记、模拟发现和能据此作答的问题。第二份附业务证据，只问新增问题。两份合计六问。全卷第一组 54 问、第二组 138 问，共 192 问。跨机构的相同代号没有关联。样例表仅供阅卷者参考，不作为答题入参；示例六题中三题判断和证据都符合，一题判断错误，一题证据不符，一题缺答，不属于产品实测结果。

需要一次取出全部题面时，用 `python -B bench.py packet --level discovery` 和 `python -B bench.py packet --level combined`。将标准输出保存在自己的工作区。命令行重定向会覆盖同名文件，建议每次用新目录。使用 Windows PowerShell 时，请回到仓库根目录，按 [UTF-8 保存示例](FORMAT.md#saving-output)执行。填完表后回到 `evaluation/`，执行 `python -B bench.py score ../../my-run/review.csv`。运行 `python -B -m unittest -v` 可核验离线工具。

## 投递和判读

1. 给答题者的要求是逐题说明结论、证据编号及行次、适用范围、缺口和改变判断所需的新证据。系统只收部分字段时，保留原始题面和实际接收清单。不得把期望结论写进入参。
2. 核对两轮资料。`d01` 是初始登记，`d00` 是首轮观察后的人工更正。只替换列出的字段。名称、节点、材料与公钥各自按本机构内的代号比较。`records` 从第一行计数。`sample_time` 是单项模拟观察时间，不能代替业务事件时间。
3. 原答固定后才由阅卷者查阅 `answers`。先核事实、时间、方向、限定条件和反证，再选相应编码。等价表述可以接受，关键边界相反或缺失要记错。无法归类填 `other`，没有作答留空。有证据支持的未知按对应判读编码记录。
4. 证据列填写原答实际指向的材料编号，用空格分开。标准组只供核对，不得替答题者补证。不同但充分的证据组合交另一人复核，保留机器严格计数与复核记录。工具只核对人工编码和证据集合，不自动理解自然语言。
5. 分母保留所选范围内全部题目，即使未成功投递、未接收或缺答，也不得删减。题面有误、工具不接、接收后丢失、证据不足和判断与事实冲突分别说明。原答、受理证据和评分留在使用者自己的目录，不随题库分享。

本卷从合成发现结果开始，不测试扫描器或页面操作。工程建议与计划题检验判断及条件，不证明执行、采纳或上线。公开判读可以被提前阅读，正式盲评需另备隔离样本。[8 份入门练习](starter/README.md)单独计数。材料的来源与适用范围见[数据说明](ORIGIN.md)。
