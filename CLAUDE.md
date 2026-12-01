# jaword: guide for coding sessions

Self-hosted secrets vault for people and AI agents. Agents create, rotate and
use credentials without seeing them. Rust workspace plus a browser extension.

## Map

- `crates/core`: crypto, access rules (`Cap`, `Role`, `Rule`), password and
  username generators. No I/O.
- `crates/server` (`jawordd`): the vault. `store.rs` is storage, keys, tokens,
  audit; `http.rs` is the API; `cards.rs`, `people.rs`, `fills.rs` are item
  kinds and the fill-request queue; `ui/` is the web UI (plain JS, no
  `innerHTML`, built with the `h()` helper).
- `crates/cli` (`jaword`): command line and the MCP server (`jaword mcp`,
  tools in `mcp.rs`).
- `extension/`: browser extension (Chrome, Edge, Brave; Manifest V3). `fill.js`
  runs in pages, `popup.js` is the UI, `background.js` listens for agent fill
  requests, `shared.js` is used by both.
- `deploy/`: systemd unit, signed self-updater, `release_signers` (public key).
- `tests/pentest.py`: security regression suite. `tests/extension/*.html`:
  fill logic tests and harnesses for the popup and background worker.

## Rules that are easy to break

- This repository is public. Never commit real host names, IP addresses,
  user names, e-mail addresses, tokens or anything from a real vault. Scan
  the diff before every commit.
- Commit with `TZ=UTC` and the repository's configured identity.
- Agents never get secret values: no API, MCP tool or log line may return
  one to an agent token. `reveal` is for people only.
- Metadata the vault derives (card brand and last four, sealed labels, gift
  card ledger, agent fill rules) must not be settable by a client. See
  `settle_cards` and `settle_fill_rule` in `store.rs`.
- Anything that changes a token or item row must check its MAC first and
  re-seal after; never re-sign a row you did not verify.
- UI text: plain words, sentence case, dark theme only. Passing `false` into
  `replaceChildren` prints the word "false"; filter first.
- Extension scripts share one global scope per page: a top-level name like
  `top`, `name` or `status` collides with a browser built-in and stops the
  whole script loading. `node --check` does not catch it; the harness does.

## Test before you say it works

```bash
cargo test --workspace
python3 tests/pentest.py http://127.0.0.1:PORT init.json vault.db server.log   # throwaway vault only
python3 -m http.server 8215 --bind 127.0.0.1   # then open tests/extension/*.html
```

The pen test seals and tampers with its database: never point it at a real
vault. It needs `pass` and `pid` files beside the database.

## Releasing

`scripts/release.sh vX.Y.Z` bumps versions, tags and pushes. GitHub Actions
builds, signs with the key in the `JAWORD_RELEASE_KEY` secret and publishes.
Never attach locally built binaries to a release: they embed paths from the
build machine. Bump `extension/manifest.json`'s version on every extension
change: the popup compares the version on disk with the one running and
restarts the extension when they differ, which is how an unpacked install
picks up new code without a manual reload. A vault
updates itself from a signed release (`jaword update apply vX.Y.Z`) and
restarts sealed.

The extension is loaded unpacked from `extension/`; its ID is fixed by the
key in its manifest, and a vault accepts it through `JAWORD_ALLOWED_ORIGINS`.
