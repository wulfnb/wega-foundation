# wega-foundation

Process sandboxing, the browser/worker protocol, networking, storage, permissions and diagnostics for the Wega browser. One of the module repositories joined by [wega](https://github.com/wulfnb/wega).

| Crate | Path | Purpose |
|---|---|---|
| `wega-platform` | `platform` |  |
| `wega-protocol` | `protocol` | Bounded private IPC contract between Wega browser services and content workers |
| `wega-network` | `network` |  |
| `wega-diagnostics` | `diagnostics` | Diagnostic events and signed error reports shared by the browser, page worker and collector |
| `wega-cookies` | `services/cookies` | Wega's bounded RFC6265bis cookie jar (extracted from wega-network) |
| `wega-storage` | `services/storage` | Wega's persistent origin storage: Cache Storage, Cache API and IndexedDB (extracted from wega-network) |
| `wega-security` | `services/security` | Wega's security policy primitives: Content Security Policy and trustworthy-origin checks (extracted from wega-engine) |
| `wega-permissions` | `services/permissions` | Wega's permission registry and device-capability tracking (extracted from wega-engine) |

Depends on: no other Wega repository.

## Develop

    cargo test --workspace --all-features -- --test-threads=1
    cargo clippy --workspace --all-targets --all-features -- -D warnings

To build the browser against a local checkout of this repository, use
`scripts/local-modules.py` in `wega`.

## Release

1. Merge to `main` and wait for CI. Tag only a commit whose "Wega with this change" job passed:
   it builds the browser with this repository's commit and runs the engine suite on Linux.
2. Tag the commit: `git tag vX.Y.Z && git push origin vX.Y.Z`. Never move a published tag.
3. Update the repositories that depend on it, in order, then `wega` with `scripts/bump-module.py`.

Every repository in one build must use the same tag of this one; two tags give two
incompatible copies of each type.
