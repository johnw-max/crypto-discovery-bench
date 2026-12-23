# Benchmark runtime / 题库运行环境

The benchmark has one set of 32 independent base institution environments and one fixed assessment corpus. The default execution path is a Linux amd64 container, so users can run the same 32 base environments on a host with a compatible Docker Linux engine. The host operating system is not itself the test environment. Additional specialist workflows under [scenarios/](../scenarios/README.md) have their own prerequisites and are not included in the default image.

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

The image is explicitly Linux amd64. On an Apple Silicon Mac, Docker must support and be configured for amd64 Linux emulation; the native macOS and Linux arm64 runtime are not claimed. The Linux amd64 container build, two-round execution and independent verification have been tested on a Windows x64 host. Apple Silicon execution has not been independently verified.

## Evidence and platform-specific material / 证据与平台专项

- The same fixed business scenario and questions are used regardless of the host. The environment manifest and each platform adapter are hash verified before execution.
- The default runtime produces actual ELF executables, SO libraries, native loader outcomes, signed business receipts, two observation rounds and independent verification. Native journal verification uses actual OpenSSL EVP SHA-384; it does not impersonate Windows CNG.
- Selected distribution packages include genuine cross-compiled Windows PE release artifacts for static inspection. Their presence does not mean that Windows code executed inside Linux.
- Where a question specifically concerns Windows PE/DLL/CNG runtime behavior, the original Windows-native control remains available using the [native specialist guide](../environments/README.md) and its pinned toolchain. This optional platform-specific sample/control does not supply missing Linux observations.
- Assessments must distinguish observed runtime evidence, static material, platform-applicable controls and the product's own scan results. No blanket equivalence between native operating-system evidence is claimed.
- A collector requiring access beyond the default container needs a separately scoped interface. Do not expose arbitrary ports anonymously.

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
