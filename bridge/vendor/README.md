# Vendored upstream tools

These are unmodified copies of the official Baochip upload tools. The gate runs them
as subprocesses with an argument list (never through a shell). They are vendored so
the board host needs no xous-core checkout, and so the exact code that touches the
board is pinned and reviewable.

| File | Upstream | Commit | License |
| --- | --- | --- | --- |
| `uf2send.py` | [betrusted-io/xous-core](https://github.com/betrusted-io/xous-core) `bao1x-boot/uf2send.py` | `01cf1df330a1e22026e8f5c3d866650977f7a744` (file), tree at `96ea02190b47568068e36793f96078f8274b035a` | Apache-2.0 |
| `bio_loader.py` | [baochip/bio-loader](https://github.com/baochip/bio-loader) `bio-loader/bio_loader.py` | `a827a3c944c44c1b507e4eab55c76fc67871a8ca` | Apache-2.0 |

To update: copy the new file over, update the commit hash here, and re-run
`tests/bridge` before installing on the board host.
