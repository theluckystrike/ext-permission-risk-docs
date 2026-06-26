# ext-permission-risk-docs

MkDocs Material documentation site for the
[`ext-permission-risk`](https://crates.io/crates/ext-permission-risk) Rust crate,
which maps Chrome / Manifest V3 extension permission strings to a risk level
(Low / Medium / High) with a short explanation.

The crate powers the permission-audit engine in the
[**zovo.one**](https://zovo.one/) Chrome-extension privacy &amp; security
scanner.

**Live docs:** <https://theluckystrike.github.io/ext-permission-risk-docs/>

## Build locally

```sh
pip install -r requirements.txt
mkdocs serve
```
