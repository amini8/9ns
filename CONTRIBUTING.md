# Contributing to 9NS

Thanks for your interest in contributing. By participating, you agree to
abide by the [Code of Conduct](CODE_OF_CONDUCT.md).

For the product overview, see [README.md](README.md); [features.md](features.md)
describes application capabilities, and [install.md](install.md) covers the
native Windows setup, repair, and uninstall workflows.

## Getting the code

```bash
git clone https://github.com/amini8/9ns.git 9ns
cd 9ns
```

## Development setup

The app is a Qt6 Windows desktop application built with the MSYS2 UCRT64
toolchain. Install the toolchain packages in an MSYS2 UCRT64 shell:

```bash
pacman -S mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,qt6-base,qt6-svg,qt6-tools,qt6-declarative,openssl,libsodium,nlohmann-json} python
```

The optional kernel driver (`src/driver/`) additionally needs Visual Studio
Build Tools (C++) and the Windows Driver Kit.

## Building and testing

From the MSYS2 UCRT64 shell at the repository root:

```bash
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release -DOPENSSL_ROOT_DIR=<msys64>/ucrt64
cmake --build build-win
```

`build-win/` is a gitignored scratch directory; never commit build outputs.

### Linux-to-Windows cross-compilation

On Linux, `scripts/setup-mxe-cross.sh` builds the MXE Qt 6 and project
dependencies, cross-compiles the application and tests, then runs CTest under
Wine. The first MXE build can take hours and requires the host packages listed
at [MXE's requirements](https://mxe.cc/#requirements). Run the script once
without options to build MXE; use `--skip-mxe-build` to reuse a populated tree.
`MXE_DIR`, `MXE_TARGET`, `MXE_JOBS`, `BUILD_DIR`, `WINE_BIN` and `WINEPREFIX`
can be set to customize the build and test environment.

### Offline regression tests

An opt-in test suite covers configuration parsing/validation, draft and
persistence semantics, query-log model behavior, background resolver jobs and
native Qt page interactions. Additional offline regressions cover DoQ stream
framing with fake I/O, hosts/domain blocklists, public-resolver imports and
cache failure handling, and restriction-preserving rule editing. They do not
establish live protocol interoperability or validate the deferred DNSSEC,
adapter, installer, or driver behavior. The widget suites (`test_querypage` and
`test_settingspages`) use Qt's offscreen platform, without constructing
MainWindow or the DNS engine. They exercise filters, inspection snapshots,
sorting, settings round-trips and signal-only page actions; offscreen rendering
is a smoke check, not full Windows DPI/high-contrast visual QA.
The suite does not touch ProgramData, real adapters, the registry or Windows
services. `test_plainupstreamproxy` uses fake TCP proxy and UDP DNS peers bound
only to IPv4 loopback; it verifies SOCKS5/HTTP CONNECT routes and that no DNS
query leaks to the UDP peer. It makes no external network requests. Configure
with `-DBUILD_TESTING=ON` and run the suite with CTest:

```bash
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release -DOPENSSL_ROOT_DIR=<msys64>/ucrt64 -DBUILD_TESTING=ON
cmake --build build-win
ctest --test-dir build-win --output-on-failure
```

Add a regression test alongside any behavior fix. Resolver import changes belong
with the `PublicResolversLoader`/`PublicResolverImport` tests. Preserve coverage
for Markdown, CSV, and TXT parsing, including BOM and extension normalization,
CSV header aliases, quoted and multiline fields, comments and named TXT entries,
malformed stamps, size limits, and stable `ListErrorCode` results. Keep test
fixtures deterministic and offline; do not use public resolvers in parser tests.
Installer regressions include command-line/license handling, recovery-manifest
merging, allow-ACE screening, and interrupted file placement under `QTemporaryDir`.
They never run setup or access real services, adapters or the registry. Native
wizard visual/accessibility checks, actual elevated installation/upgrade,
`/uninstall` (GUI and silent, with both keep-data choices), `/repair`, DNS restoration
and driver-store cleanup still require a disposable Windows VM. Other forwarding-proxy
framing and settings tests are socket-free; full SOCKS5/SOCKS4a/HTTP CONNECT
interoperability, authentication, rule enforcement and shutdown with live clients
require separate manual verification. Keep network fixtures confined to loopback
and do not use public endpoints in the offline suite.
The release workflow runs the offline suites before building distribution packages.

### Internationalization

The app uses Qt Linguist catalogs in `translations/9ns_<locale>.ts` for German
(`de`), Arabic (`ar`), Persian (`fa`), Simplified Chinese (`zh_CN`), Korean
(`ko`), Japanese (`ja`), Spanish (`es`), Russian (`ru`), Hindi (`hi`), Malay
(`ms`), Armenian (`hy`), Turkish (`tr`) and French (`fr`). English (`en`) is
the source-language default and fallback. The Windows package includes compiled
catalogs as application resources; no separate translation files need to be
installed. The language preference is stored in the current user's Qt settings,
independently of `config.json`. Restart 9NS after changing the language.

Qt LinguistTools (`qt6-tools` and `qt6-declarative` in MSYS2; `qt6-qttools` in MXE) is required for
catalog extraction and compilation. After adding or changing user-facing `tr()`
strings, refresh the source entries from the MSYS2 UCRT64 shell:

```bash
cmake --build build-win --target update_translations
```

Translate the new entries in each `.ts` catalog, then build normally; CMake's
`9ns_lrelease` target compiles and embeds the `.qm` resources. With
`-DBUILD_TESTING=ON`, run `test_settingspages` to verify that every catalog
loads, the language selector persists its choice, English remains the fallback,
and Arabic/Persian select right-to-left layout. `test_technicalinputs` verifies
that server, wizard and rule address/hostname/path fields remain left-to-right
under RTL. The settings-page suite also exercises Qt singular/plural selection
and validator fixtures for source-inventory omissions, locale metadata, plural
form counts and contents, and rich-text tag nesting. The validator extracts the
source inventory with `lupdate` by default and checks placeholder and line-break
preservation; Qt LinguistTools must therefore be available in `PATH` or through
Qt's configured tool paths.

```bash
python scripts/validate_translations.py
cmake --build build-win --target test_settingspages test_technicalinputs
ctest --test-dir build-win -R '^(test_settingspages|test_technicalinputs)$' --output-on-failure
```

### Windows service, Query Inspector and packet-loss validation

The Windows CI workflow builds and runs the fake-SCM service-install tests and
the offscreen `QueryDetailsDialog` widget test. The Inspector test covers
separate packet views, decoded CNAME/MX/SRV data (including compressed names),
malformed RDATA bounds, and live decoded-field/hex-dump filtering, including
a 65,535-byte packet stress case. To build those tests and the local-only
deterministic fake-upstream benchmark in an MSYS2 UCRT64 shell:

```bash
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release -DOPENSSL_ROOT_DIR=<msys64>/ucrt64 -DBUILD_TESTING=ON
cmake --build build-win --target test_windowsserviceinstall test_querydetails benchmark_resolver_packetloss
ctest --test-dir build-win -R '^(test_windowsserviceinstall|test_querydetails)$' --output-on-failure
```

Then run the matrix from PowerShell (or invoke it with Python from another shell):

```powershell
py scripts/benchmark_resolver_packetloss.py `
  --exe build-win/benchmark_resolver_packetloss.exe `
  --output build-win/packet-loss-fake-upstream.csv
py scripts/analyze_packetloss_benchmark.py `
  build-win/packet-loss-fake-upstream.csv `
  --output build-win/packet-loss-fake-upstream-review.md
```

The SCM tests use injected fakes and do not contact the real Service Control
Manager. The benchmark uses deterministic fake upstreams and synthetic sleeps;
`legacy` is a disposition simulation using the current DNS path, not a historical
binary comparison. Its timings are not real packet-loss or Winsock measurements.

Run the live protocol verification suite against public resolvers before
submitting protocol or networking changes:

```bash
python scripts/live_test.py
```

Kernel driver (requires the WDK):

```cmd
src\driver\build.cmd
```

Full packaging (portable zip and setup installer, includes the driver):

```bash
python scripts/package_windows.py
python scripts/create_setup.py
```

Continuous integration runs the same steps on every push to `master`; tag
releases with `v*` to publish a GitHub Release.

## Code style

Please match the surrounding code:

- PascalCase types and files, camelCase functions and locals, trailing
  underscore for members (`s_`, `logger_`), `k`-prefixed constants.
- UTF-8 `std::string` internally; Win32 APIs get `std::wstring` via
  `widen()`/`narrow()` from `Text.h` at the boundary.
- Errors: throw `std::runtime_error` naming the offending value; state
  threading contracts and preconditions in header comments.
- RAII for handles; owners delete copy ctor/assignment.
- Includes: system/Win32 first, then Qt, then project headers; `#pragma once`
  in every header.
- Every new `.cpp` must be listed in `CMakeLists.txt` or it will not build.

## Commits and pull requests

- Commits are terse lowercase one-liners.
- Keep pull requests focused: one feature or fix per PR.
- Describe what changed and why, and how you tested it (including the live
  suite results for protocol work).
- Update `README.md` or `AGENTS.md` when behavior, config schema, or the
  build process changes.

## Reporting bugs

Open a GitHub issue with:

- 9NS version and Windows version
- The `config.json` (redact anything private) and relevant log lines from
  `%ProgramData%\9NS\9ns.log`
- Steps to reproduce and expected versus actual behavior

## License

By contributing, you agree that your contributions are licensed under the
[GNU Affero General Public License v3.0](LICENSE).
