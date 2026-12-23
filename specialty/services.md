# Additional service workflows on Linux amd64

C02, C03, C04, P01, R04 and T04 add their signed, role-specific application workflows on top of the same two-round base institution environment. The launcher uses the verified Linux runtime and the existing scenario sources. Each run requires a fresh output directory outside the checkout and writes two collection projections, workflow receipts, the native evidence and a completion receipt after independent native verification. The source profile and private work directories are not collection targets.

Run from the repository root in the provisioned Linux amd64 toolchain described by [the common runtime](../portable/README.md):

```sh
python3 -I -B specialty/services.py C02 --out /path/new-service-run --go /path/go/bin/go --cc /usr/bin/gcc --node /path/node --openssl /usr/bin/openssl
```

Add `--pause` to observe the two READY windows, using the printed `front-1` / `front-2` directory and only the listed loopback targets. Enter `next` and `reset` respectively. Preserve the two collection records separately. A run is complete only when `completed.json` is present, both windows have finished, the application and native children exited successfully, and independent native verification passed. Use the same command with `--verify` and the existing output directory to recheck retained native evidence and declared collection-file identities without re-running a business operation. This does not reproduce live application behavior or establish what a separate collector observed.

T04 additionally verifies the selected source file hashes, signed index/journal evidence, distinct application-role identities, actual native library load and missing-library control, and read-only projection. Its Linux adapter binds the actual ELF executables and SO libraries and the foreign-format static PE release material. These filename substitutions are explicitly locked, do not relabel executable bytes as another platform, and do not change the signed business decisions. The original Windows-native workflow and fixtures remain available for Windows-specific observations.
