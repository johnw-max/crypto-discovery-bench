# 密码资产发现基准

32 家模拟机构分布在八个行业。可以让自己的工具采集本地材料，观察同一机构在两轮之间的变化，也可以直接从给定证据练习判读。

|目标|入口|
|---|---|
|从源代码构建运行实例，查看证书、服务、二进制与调用关系|[本地运行](environments/README.md)|
|在独立内部网络重建发布、交接、接收和归档节点|[Linux 容器](containers/README.md)|
|从固定证据评估资产、依赖、风险、工程建议和迁移计划|[离线题与评分](evaluation/GUIDE.zh.md)|

## 先看一家

[对照表](DIRECTORY.md)列出每家机构的两套编号。以云文档服务 C02 为例，两个服务名共用同一端口。分别采集它们的实际叶证书，比较两轮的证书、公钥和签发链。再检查归档签名能否证明接收方启用了这一版文件。

Windows x64 本地实验需要 Python 3.14、Node 24.19、OpenSSL 3.5.7、Go 1.26.8 和 Zig 0.14.1。编译器摘要锁定在 build_local.py。请将工具加入 PATH，或按[运行说明](environments/README.md)指定可信路径。使用短路径，从仓库根目录运行。

```powershell
python -I -B -X utf8 environments/launch.py accept C02 --out ../document-run
python -I -B -X utf8 environments/launch.py verify C02 --out ../document-run
```

要手动采集，改用 start 和新目录。仅接触当前实例当轮范围中的本机回环端点、部署仓与选中卷。保留每个服务名。第一轮结束输入 next，第二轮结束输入 reset。完整题包、签章回执、组织者记录和参考答案都不属于采集输入。

固定题共 192 问，公开评分只适用于对应证据。现场实验要按实际观察另记。建议分别写明文件存在、已加载、已处理、观察不足四种状态。这里没有真实硬件设备或产品运行结果。
