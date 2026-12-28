# Third-party notices

Lian itself is distributed under the Apache License 2.0 (see `LICENSE.txt`).

## Bundled parser binaries

Platform wheels ship prebuilt tree-sitter grammar binaries under `lian/lib/<platform>/`
(`linux_x86_64` uses `.so`, `windows_x86_64` uses `.dll`). The Linux checkout
contains Lian's existing parser binaries. To build the parsers for a release,
`scripts/build_parsers.py` uses the immutable revisions in
`scripts/grammars.lock.json`. The license files for those revisions are
provided in `licenses/<language>.txt` and included in the wheel.

| Language | Upstream project | Pinned commit | License |
| --- | --- | --- | --- |
| `c` | https://github.com/tree-sitter/tree-sitter-c | `d15369af3cb6031badc69eb02c809f5894bd6234` | MIT |
| `cpp` | https://github.com/tree-sitter/tree-sitter-cpp | `70095df84e82f9d022ed884aaf6d002dca0cc11d` | MIT |
| `csharp` | https://github.com/tree-sitter/tree-sitter-c-sharp | `d029bdbb8484e1fcbf87fc702cf269a9dfb3539f` | MIT |
| `go` | https://github.com/tree-sitter/tree-sitter-go | `2346a3ab1bb3857b48b29d779a1ef9799a248cd7` | MIT |
| `java` | https://github.com/tree-sitter/tree-sitter-java | `e10607b45ff745f5f876bfa3e94fbcc6b44bdc11` | MIT |
| `javascript` | https://github.com/tree-sitter/tree-sitter-javascript | `58404d8cf191d69f2674a8fd507bd5776f46cb11` | MIT |
| `typescript` | https://github.com/tree-sitter/tree-sitter-typescript | `75b3874edb2dc714fb1fd77a32013d0f8699989f` | MIT |
| `python` | https://github.com/tree-sitter/tree-sitter-python | `26855eabccb19c6abf499fbc5b8dc7cc9ab8bc64` | MIT |
| `ruby` | https://github.com/tree-sitter/tree-sitter-ruby | `ad907a69da0c8a4f7a943a7fe012712208da6dee` | MIT |
| `php` | https://github.com/tree-sitter/tree-sitter-php | `5c10d02ee7baab9c3dc3b269707bf8376b332b12` | MIT |
| `rust` | https://github.com/tree-sitter/tree-sitter-rust | `77a3747266f4d621d0757825e6b11edcbf991ca5` | MIT |
| `llvm` | https://github.com/benwilliamgraham/tree-sitter-llvm | `2914786ae6774d4c4e25a230f4afe16aa68fe1c1` | MIT |
| `smali` | https://github.com/tree-sitter-grammars/tree-sitter-smali | `cdf4fd71a6e24cc1da5b1061420f2489fc9e8ff3` | MIT |

`abc.so` (Linux only) comes from the existing Lian checkout. The ABC grammar
source and license provenance still need confirmation before a public release.
The pinned parser build does not produce a Windows ABC DLL.

## Python dependencies

Runtime dependencies (`tree-sitter==0.25.2`, `pandas`, `pyarrow`, `networkx`, `numpy`,
`PyYAML`, optional `mcp`, `streamlit`, `matplotlib`, `line_profiler`) are installed from
PyPI under their own licenses (for example, the `tree-sitter` runtime is MIT licensed).
