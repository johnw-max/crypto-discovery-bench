# Synthetic supplier tools · 合成供应组件

Build three Windows x64 tools from the Go standard library for offline inventory exercises. The build never runs its outputs. Use only local synthetic files.

三个 Windows x64 组件只依赖 Go 标准库，供离线盘点练习使用。构建过程不会运行生成物。仅使用本地合成文件。

## Build · 构建

Use Python 3.10+ and a trusted local Go 1.26.8 Windows x64 distribution. In PowerShell, start in this directory with the trusted Go installation on PATH. Choose a new output directory outside the checkout.

使用 Python 3.10 及以上版本和可信的本地 Go 1.26.8 Windows x64 安装。确认 PATH 指向该安装后，在此目录打开 PowerShell，选用检出目录以外的全新输出位置。

~~~powershell
$compiler = (Get-Command go.exe -CommandType Application | Select-Object -First 1).Source
$dest = Join-Path ([System.IO.Path]::GetTempPath()) ('suppliers-' + [guid]::NewGuid())
python -I -B -X utf8 build.py --go $compiler --out $dest
Get-Content (Join-Path $dest 'bom.json')
~~~

The builder checks the Go driver hash, version and LF-normalized source hashes. It disables module downloads, VCS access, cgo and toolchain switching. It stages the three executables and a file inventory in a temporary workspace with separate caches. Keep the output local. Review the complete compiler installation separately.

构建入口核对 Go 主程序摘要、版本与统一换行后的源码摘要，关闭模块下载、版本库访问、cgo 和工具链自动切换。临时工作区使用独立缓存，成功后输出三个程序及文件清单。输出仅留本地。完整工具链的可信性需另行确认。

## Interfaces · 接口

- **loan-signer** takes an empty directory and revision 1 or 2. Revision 2 also takes the preceding document’s SHA-256 in hex. It emits a JSON document, a detached Ed25519 signature and the public key. Each invocation creates its own signing key pair. The caller checks document lineage and verifies the signature with the corresponding public key.\
  传入空目录和版本号 1 或 2。第二版另需前一文书的十六进制 SHA-256。输出 JSON 文书、独立 Ed25519 签名和公钥。每次调用生成独立的签名密钥对。接收方核对文书的前后关联，并用对应公钥验证签名。
- **capture-export** reads a headerless CSV journal with merchant, channel, capture ID, gross cents and status. It emits CSV with a header and a SHA-256 checksum for each data row. The pipe character (`|`) is reserved for computing the checksum and is not allowed inside any field.\
  读取无表头的 CSV 流水，字段依次为商户、渠道、交易编号、金额（分）及状态。输出带表头的 CSV，每条数据记录附 SHA-256 校验值。竖线（`|`）专用于计算校验值时分隔字段，因此不能出现在字段内容中。
- **partner-normalizer** reads the exported CSV and writes a JSON array for card and wallet records. It checks the entire input before emitting data. Checksums alone cannot authenticate a sender.\
  读取导出的 CSV，输出银行卡和钱包记录的 JSON 数组。整批输入校验完成后才输出数据。仅凭校验值无法确认发送方身份。
