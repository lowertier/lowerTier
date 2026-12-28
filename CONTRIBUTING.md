# Contributing to lowertier

[中文](CONTRIBUTING_zh.md)

## Set up

You need rustup, LLVM and Clang, and `protoc`. Cargo installs the nightly pinned in `rust-toolchain.toml`.

On Debian or Ubuntu:

```bash
sudo apt-get install -y musl-tools llvm clang protobuf-compiler bridge-utils mold
git clone https://github.com/lowertier/lowerTier.git
cd lowerTier
cargo build --release --locked -p lowertier --bins
```

The CI targets are Linux (musl) and macOS and Windows, each on x86_64 and aarch64. See `.github/workflows/core.yml` for the exact builds.

| Path | Contains |
| --- | --- |
| `lowertier/` | The node, the command-line tool, and the web interface (`lowertier/gui`, built files committed) |
| `lowertier-tracker/` | The tracker and STUN server |
| `lowertier-contrib/lowertier-ffi/` | C interface for platform clients |
| `docs/` | Guides; `docs/design/` holds protocol and implementation notes |
| `packaging/`, `python/lowertier/` | Standard-library wheel builder and command launchers |
| `script/` | Install script, test harnesses, and benchmarks |

## Rules

- Keep the current protocol and configuration format. Do not add compatibility paths for older builds; update test nodes after breaking changes.
- Commit to `main` with conventional messages: `feat:`, `fix:`, `docs:`, `test:`, `chore:`.
- Update the docs in the same change. After changing an option in `lowertier/src/common/config_schema.rs`, regenerate the reference:

```bash
python3 script/docs/options-reference.py > docs/options.md
```

## Tests

Keep tests few and meaningful. A test stays only if it locks a real invariant: protocol, cryptography, authentication, ACLs, the packet path, or a resource bound.
No scalar-plus-batch copies of one assertion, no combinatorial matrices unless each cell is a different invariant, and no ignored benchmarks in `src/`.
CI holds the core suite to at most 500 tests.

```bash
cargo test -p lowertier --lib
```

After a release build, check that two nodes with no configured peers find each other through a tracker and carry data:

```bash
cargo build --release -p lowertier --bin lowertier -p lowertier-tracker --features lowertier-tracker/server --bin lowertier-tracker
python3 script/tests/tracker-bootstrap-test.py
```

On Linux, bridge tests need:

```bash
sudo modprobe br_netfilter
sudo sysctl net.bridge.bridge-nf-call-iptables=0
sudo sysctl net.bridge.bridge-nf-call-ip6tables=0
```

## Release packaging

The workspace version, the three inherited versions in `Cargo.lock`, `MARKETING_VERSION` in `ios/project.yml`, and `VERSION` move together. The release tag adds a leading `v`. Both Cargo manifests point to the same ZIP per platform.

```bash
python3 -m unittest discover -s packaging -v
python3 packaging/build_wheels.py --artifacts release-assets --output dist --verify
```

The input directory contains the six `lowertier-OS-ARCH` artifact directories from one successful core run. The separate `lowertier-ios-arm64` artifact stays outside this directory. [iOS packaging](docs/ios-app.md#build-and-sign) checks the app and packet tunnel extension before upload. Release packaging checks the executable formats and rejects dynamic Linux binaries. Local Python builds use a host-only Linux tag for dynamically linked programs.

For a backfill, `--zips release-downloads` replaces `--artifacts release-assets`. This mode reads the original ZIPs and their published `SHA256SUMS` for the version in `VERSION`. It preserves the archived binaries, drivers, license and README. Standalone verification uses `python3 packaging/build_wheels.py --output dist --verify` with the same packaging revision.

The release workflow defaults to GitHub Releases only. The optional `publish_pypi` workflow input requires a PyPI trusted publisher configured for this repository, `release.yml`, and the `pypi` environment. The isolated publisher receives only the wheel artifact.

## Questions

Open an [issue](https://github.com/lowertier/lowerTier/issues).
