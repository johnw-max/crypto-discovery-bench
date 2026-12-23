# Benchmark runtime / 题库运行环境

The benchmark has one set of 32 independent base institution environments and one fixed assessment corpus. The default execution path is a Linux amd64 container, so users can run the same 32 base environments on a host with a compatible Docker Linux engine. The host operating system is not itself the test environment. Additional specialist workflows under [scenarios/](../scenarios/README.md) are invoked separately from the normal base-environment operation.

题库包括同一套 32 家机构基础环境和固定评测题。默认通过统一 Linux amd64 容器运行；具备兼容 Docker Linux 引擎的电脑使用相同的机构基础环境。可选专项业务流程有各自的额外前置条件。

## Quick start / 快速运行

Run these commands from the repository root with Docker configured for Linux containers.

```sh
docker build --platform linux/amd64 -f portable/Dockerfile -t crypto-bench-linux:local .
docker run --rm --network none --platform linux/amd64 crypto-bench-linux:local list --workspace /work
docker volume create crypto-bench-data
docker run --rm --network none --platform linux/amd64 -v crypto-bench-data:/work crypto-bench-linux:local accept C04 --out /work/C04 --workspace /work
docker run --rm --network none --platform linux/amd64 -v crypto-bench-data:/work crypto-bench-linux:local verify C04 --out /work/C04 --workspace /work
```

Use a different output directory for every independent execution. The named volume retains observation receipts; removing a container does not erase the volume. For a whole-corpus execution, use `accept all --out /work/all --workspace /work --jobs 2` with the same container arguments. Mounting a host directory requires it to be writable by UID 65532. No privileged container or host network is required. Default live services use internal loopback connections, and no port is published by default.

首次构建镜像时会下载预先锁定的基础镜像和工具链。每家机构可从零生成两轮实际运行材料，再独立核验；输出保存到独立目录，默认不访问外部网络。无需先在 Windows 运行一次，也不需要将宿主机的整个文件系统挂载给容器。

The image is explicitly Linux amd64. On an Apple Silicon Mac, Docker must support and be configured for amd64 Linux emulation; the native macOS and Linux arm64 runtime are not claimed. The Linux amd64 base-environment container build, two-round execution and independent verification have been tested on a Windows x64 host. Apple Silicon execution has not been independently verified.

## Additional workflows / 专项业务流程

Use the same runtime to run the additional transaction and role workflows:

```sh
docker run --rm --network none --platform linux/amd64 crypto-bench-linux:local specialist list
docker run --rm --network none --platform linux/amd64 -v crypto-bench-data:/work crypto-bench-linux:local specialist accept H03 --out /work/H03-specialist
docker run --rm --network none --platform linux/amd64 -v crypto-bench-data:/work crypto-bench-linux:local specialist verify H03 --out /work/H03-specialist
docker run --rm -it --network none --platform linux/amd64 -v crypto-bench-data:/work crypto-bench-linux:local specialist start H03 --out /work/H03-live
```

The specialist command selects the correct workflow using the institution ID. It retains the additional business evidence, signed role receipts and independently checked collection windows alongside the native observation receipts. Use a separate fresh case output directory; verification reads the existing completed output and does not generate a replacement. A specialist window index describes declared available material, not the output of a collector.

专项命令按机构编号自动选择对应业务流程，保留新增的业务交接材料、岗位签名回执及双轮采集范围，并核验基础运行证据。每次运行使用不同的新目录；核验只读取已完成的记录，不生成替代结果。窗口索引说明提供给采集器的材料，并非采集器实际发现的结果。

The container specialist command covers 28 institutions. Finance workflows use the host specialist command below, running Linux amd64 workers and isolated role containers. No worker receives the Docker socket or host privileges. The base and specialist assessment inputs are unchanged.

统一容器专项命令覆盖 28 家机构。金融专项使用下列宿主机入口，在 Linux amd64 工作容器和隔离角色容器内运行。工作容器不挂载 Docker socket，不获得宿主机特权。基础环境及固定评估材料不变。
### Finance specialist on the host / 宿主机金融专项

Run from the checkout using Python 3.12+ on the host and an already-running, trusted local Docker engine configured for Linux containers. Build the runtime from this exact checkout using the preceding Docker build command. Supply the **complete local image ID** obtained with:

```text
docker image inspect --format '{{.Id}}' crypto-bench-linux:local
```

Preinstall trusted Linux amd64 role images before running: a Node.js 24 image with built-in SQLite and AES-KWP support, and for F01/F02 a distinct Python 3.12+ TLS image without a custom entrypoint. The role images must have no declared volumes, health checks or exposed ports. F03 uses the runtime image for its Python roles; F04 only requires Node. Do not provide a mutable tag. Prefer the verified full local image ID returned by local inspection. For compatibility with the trusted role images inspected on the validation host, the command also recognizes these already-installed role references: `node@sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530` and `python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`. A registry digest and a local image ID are distinct kinds of identifier. The listed references were observed in the local engine metadata; public registry availability or cross-host pull reproducibility is not independently established. Do not treat them as a prescribed download command. The command resolves an explicitly supplied local image, never pulls or builds it. Use only images you trust.

从仓库根目录、宿主机 Python 3.12+ 执行，已有可信本地 Docker 引擎并支持 Linux 容器。先按前文命令从本次仓库构建统一运行镜像，再通过上述命令取得本地完整镜像 ID。运行前由操作者准备可信的 Linux amd64 角色镜像：支持内置 SQLite 和 AES-KWP 的 Node.js 24，F01/F02 还需独立、支持 TLS 的 Python 3.12+ 镜像（无自定义入口）。角色镜像不得声明卷、健康检查或公开端口；F03 的 Python 角色使用统一运行镜像，F04 仅需 Node。建议使用本机检查确认的完整镜像 ID。入口也识别上述已在验证宿主本地引擎元数据中观察到的角色镜像引用，但公共注册表可用性和跨宿主拉取可复现性尚未独立确认，不能据此视为指定下载命令。注册表摘要不等于本地镜像 ID，不接受可变标签。运行入口不会拉取或构建镜像，只使用操作者信任的本地镜像。

```text
python -I -B -X utf8 portable/launch.py specialist list
python -I -B -X utf8 portable/launch.py specialist accept F01 --out ../F01-finance --runtime-image <runtime-id> --node-image <node-id> --python-image <python-id>
python -I -B -X utf8 portable/launch.py specialist accept F02 --out ../F02-finance --runtime-image <runtime-id> --node-image <node-id> --python-image <python-id>
python -I -B -X utf8 portable/launch.py specialist accept F03 --out ../F03-finance --runtime-image <runtime-id> --node-image <node-id>
python -I -B -X utf8 portable/launch.py specialist accept F04 --out ../F04-finance --runtime-image <runtime-id> --node-image <node-id>
```

Replace placeholders with the complete IDs. Choose fresh, short output directories outside the checkout whose parent already exists. Run one finance case at a time. The resource guard reserves free host memory (`--reserve-gib`, minimum 2 GiB); increase it for the actual host and other active work. A low-memory or ownership failure stops the run rather than changing Docker settings. Only the owned isolated resources are managed; the uniquely labelled evidence volume is retained, and logs and receipts remain local. No remote context, host socket, published service ports or global cleanup. The accept workflow automatically materializes both observation rounds, validates the material indexes, and includes an independent verification of the retained observation. It is not an interactive collection session: host finance `start` and standalone `verify` are not offered. The recorded indexes do not establish external collector success. The role workflows are purely synthetic. Windows x64 hosting Linux amd64 has been exercised; Linux/macOS host-specific runtime behavior and Apple Silicon emulation require separate verification.

将占位符替换为完整本地 ID。在仓库外、父目录已存在的位置选全新的短路径。每次运行一家金融机构；资源保护保留宿主机空闲内存（`--reserve-gib`，最少 2 GiB），按电脑及同时运行的任务调高。内存不足或资源归属无法确认时停止，不更改 Docker 设置。仅管理本次隔离资源；唯一标记的证据卷保留，日志与回执本地保管。不使用远程引擎、不挂载宿主机 socket、不发布服务端口、不全局清理。accept 自动完成两轮、校验材料索引，并独立核验保留的观察结果；不是人工采集会话，不提供金融宿主入口的交互式 start 或独立 verify。索引不证明外部采集器成功，业务材料均为合成。已执行 Windows x64 宿主下 Linux amd64；Linux/macOS 宿主行为、Apple Silicon 仿真须另行验证。

## Evidence and platform-specific material / 证据与平台专项

- The same fixed business scenario and questions are used regardless of the host. The environment manifest and each platform adapter are hash verified before execution.
- The default runtime produces actual ELF executables, SO libraries, native loader outcomes, signed business receipts, two observation rounds and independent verification. Native journal verification uses actual OpenSSL EVP SHA-384; it does not impersonate Windows CNG.
- Selected distribution packages include genuine cross-compiled Windows PE release artifacts for static inspection. Their presence does not mean that Windows code executed inside Linux.
- Where a question specifically concerns Windows PE/DLL/CNG runtime behavior, the original Windows-native control remains available using the [native specialist guide](../environments/README.md) and its pinned toolchain. This optional platform-specific sample/control does not supply missing Linux observations.
- Assessments must distinguish observed runtime evidence, static material, platform-applicable controls and the product's own scan results. No blanket equivalence between native operating-system evidence is claimed.
- A collector requiring access beyond the default container can use the [scoped remote scanning profiles](../containers/REMOTE-SCAN.md). Do not expose arbitrary ports anonymously.

这些差异来自操作系统和密码学实现。平台特有的运行证据分开核验，不将 Linux 的 SO 加载、OpenSSL 摘要或静态 PE 文件误记成 Windows DLL/CNG 的执行结果。

## Advanced native Linux execution / Linux 原生高级用法

For environments that already provision Linux amd64 tools, the same default runtime can be invoked without Docker. Tested requirements: Python 3.12.16, Node 24.24.0, OpenSSL 3.5.10, Go 1.26.8, GCC 14.2.0 and OpenSSL development headers.

```sh
python3 -I -B portable/launch.py list
python3 -I -B portable/launch.py accept C04 --out /path/out \
  --go /path/go/bin/go --cc /usr/bin/gcc \
  --node /path/node --openssl /usr/bin/openssl --jobs 1
python3 -I -B portable/launch.py verify C04 --out /path/out \
  --openssl /usr/bin/openssl
```

The interactive `start` command preserves the fresh two-round workflow; `accept all --jobs 2` runs all institutions. Output and workspace must be outside the source repository. The launcher creates a new verified staging directory for each invocation and deletes only its own temporary staging. `portable/prepare.py --stage /path/unique/environments` prepares the same validated runner directly.

The Dockerfile pins the immutable base image, dated signed Debian package repositories and official Go/Node archives; mismatched compiler checksums stop the build. Toolchain provenance is recorded in `docker-lock.json` and `overlay-lock.json`. No downloading or installing occurs during a benchmark run. The optional static Windows binary build additionally requires official Zig 0.14.1:

```sh
python3 -I -B portable/static_windows.py --go /path/go/bin/go \
  --zig /path/zig-0.14.1/zig --out /path/windows-static
```

This builds and independently checks the machine type and exported functions of genuine Windows PE and DLL samples from pinned source. It does not run Windows code. The original Windows-native environment retains its own toolchain validation.
