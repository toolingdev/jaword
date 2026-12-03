# jaword

Self-hosted secrets vault built so AI agents can create, rotate and manage
credentials **without ever seeing them**. One Rust codebase: server with web
UI, CLI, and MCP server.

- Status: v0.1.0
- Intended deployment: a small container, loopback listener, HTTPS via a private overlay network (e.g. `tailscale serve`)

## How agents rotate a password they never see

1. Agent calls `secret_rotate("home-lab/proxmox-root")` over MCP (or `jaword rotate`).
2. The vault generates the new value and stores it as a `pending` version.
3. The vault's rotation driver pushes it to the real system (SSH command or
   local program). The secret travels on the child's stdin only.
4. Driver succeeds: pending becomes `current`. Driver fails: old value stays
   current, new one is parked as `failed`.
5. The agent gets back `{rotated: true, version: N}`. No value.

The MCP server has no tool that returns a value, and the server refuses
`reveal` for any token with role `agent`, whatever its rules say.

## Layout

| Path | What |
|---|---|
| `crates/core` | Crypto, generator, access rules. No I/O, so it can compile to WASM (browser extension) and mobile bindings later. |
| `crates/server` | `jawordd`: HTTP API, encrypted SQLite store, audit log, rotation drivers, embedded web UI. |
| `crates/cli` | `jaword`: CLI and `jaword mcp` (stdio MCP server). |
| `deploy/` | systemd unit and container provisioning script. |
| `tests/pentest.py` | Black-box attack suite (81 checks). |

## Security design

**Keys.** Passphrase → Argon2id (128 MiB, t=3) → wraps a random 256-bit master
key. A recovery key wraps the same master key. HKDF derives separate keys for
wrapping, metadata, audit, tokens and row integrity. The master key exists
only in server memory; after every restart the vault is **sealed** until
someone enters the passphrase.

**Storage.** Every secret version gets its own random data key
(XChaCha20-Poly1305), wrapped by the master-derived key. Usernames, URLs,
notes and driver configs are encrypted too. Each ciphertext is bound to its
row, and rows carry a MAC, so editing the database directly (swapping two
secrets, rolling a version back, upgrading a token to admin, un-revoking a
token) is detected rather than obeyed. API tokens are stored only as HMACs.

**Access.** Tokens have a role (`admin`, `human`, `agent`) and path rules like
`home-lab/**=list,generate,rotate`. Capabilities: `list create update generate
rotate delete write reveal`. `write` (supplying a value yourself) is separate
from `update` (metadata), so an agent cannot set a secret to something it
knows. Default deny.

**Audit.** Every action, including denied ones, goes to an HMAC-chained log.
`jaword audit --verify` detects edited or deleted rows.

**Network.** Listens on loopback only; Tailscale serve provides HTTPS. Host
and Origin pinning, strict CSP, bearer-token auth with no cookies, 64 KiB body
cap, header timeout, connection cap. `init` is refused through any proxy.

**Process.** No `unsafe` in this repo. systemd sandbox (no capabilities,
read-only filesystem, no core dumps), container has swap disabled.

### Known limits (read these)

- This protects secrets from the **model's context and transcripts**. An agent
  with a root shell on a target machine can still read a secret where it lands
  on that machine.
- A saved admin token on a workstation is readable by anything running as you.
  Do admin work in the web UI; keep only a scoped token on disk.
- Someone who can write the database **and** roll the whole file back to an
  older copy is not detected (no external anchor yet). Ship the audit log off
  the box to close that.
- Request bodies holding a secret are not wiped from server memory after use.
- Not independently audited. The pen test here was done by the same author as
  the code.

## Daily use

```bash
jaword ls home-lab/
jaword new home-lab/gitea-admin --username admin        # value generated in vault
jaword rotate home-lab/proxmox-root                         # push new value via driver
jaword show home-lab/proxmox-root                           # metadata + history
jaword reveal home-lab/proxmox-root                         # humans only
jaword run -e PGPASSWORD=work/database -- psql ...    # inject into one command
jaword audit --verify
```

Every item has a **path** (its unique address, used by access rules and
agents, e.g. `home-lab/proxmox-root`) plus ordinary fields: name, website, username,
tags, notes.

### Changing a password

For most things (a utility company, a bank, a router) changing a password is
something you do on the site yourself. The vault's part:

1. **Change password** makes a new one: random characters, or 4 to 10 words.
2. Look at it, adjust it, **Keep** it. Nothing changes until you do.
3. Set it on the site. The old password stays in History.
4. If the site did not take it, **Use again** on the old version puts it back.

```bash
jaword gen home/router --words 5        # vault-side, value not shown
jaword restore home/router --version 2  # go back to an earlier version
```

Automatic rotation (below) is an optional extra for systems you administer.

### Folders

In the web UI people work with folders (Personal, Work, Business…) and item
names. Underneath, a folder is just a path prefix, so agents and access rules
keep stable addresses like `personal/banks/chase`.

```bash
jaword folder ls
jaword folder new business
jaword mv work/vpn business/vpn
jaword folder mv personal home             # rename, contents follow
jaword folder rm old --move-to archive     # keep the items
jaword folder rm old                       # delete folder and items
```

Moving needs `delete`+`list` at the source and `create` at the destination,
and is refused if it would let the mover read values it could not read before.

### Import and export

```bash
jaword import export.csv --prefix logins --dry-run   # preview
jaword import export.csv --prefix logins --remove-source
jaword export --out backup.csv                       # humans only, plain text
jaword export --out inventory.csv --metadata-only    # no values, fine for agents
```

Import reads CSV exports from 1Password, NordPass, Bitwarden, Chrome/Edge,
Firefox, LastPass and KeePassXC, from the web UI (**Import**), the CLI, or the
`secret_import_file` MCP tool. Folders in the export are kept, and logins
already in the vault are left alone, so an import can be run twice. One-time-code (TOTP) seeds are not imported yet.
Agents can run an import through the `secret_import_file` MCP tool: the tool
reads the file and returns only counts and paths. A full export is plain text
by nature, so it needs a token with `reveal`.

After a reboot of the container: open the web UI and enter the passphrase, or
run `jaword unseal`.

### Setting up rotation (admin only)

In the web UI, open an item and choose **Set up rotation**. Four steps, no
configuration files:

1. **How**: a user on a server (over SSH), or your own script.
2. **Where**: the server and the account whose password changes.
3. **Check**: the vault shows the server's fingerprint for you to confirm,
   gives you a short script to run once on that server, then tests the whole
   path without changing anything.
4. **Schedule**: only when asked, or every 30 days, 90 days or year.

The script in step 3 lets the vault's key run one helper on the server, and
that helper only sets passwords for accounts listed in
`/etc/jaword-rotate/accounts`. No shell, no other accounts.

Scheduled rotations run inside the vault and pause while it is sealed. A
failed one keeps the old password and is retried the next day.

From the CLI the same setup is a JSON file:

```json
{"type": "ssh", "host": "hypervisor-1", "user": "root",
 "command": "chpasswd", "stdin": "svc-backup:{{new}}\n", "every_days": 90}
```

```bash
jaword driver home-lab/backup-user --file setup.json
```

`{{new}}`, `{{old}}`, `{{username}}` are allowed in `stdin` only, never in the
command line. The vault uses its own SSH key and only host keys you have
confirmed (`/var/lib/jaword/.ssh`).

## Build, test, deploy

```bash
cargo test                                            # 40 unit tests
cargo build --release
cargo zigbuild --release --target x86_64-unknown-linux-musl   # static Linux
cargo audit                                           # dependency advisories
```

Pen test (throwaway instance only, it seals and tampers with the database):

```bash
python3 tests/pentest.py http://127.0.0.1:8212 init.json vault.db server.log
```

Server configuration is by environment: `JAWORD_DB`, `JAWORD_LISTEN`,
`JAWORD_ALLOWED_HOSTS` (see `deploy/jawordd.service`).

## Updates

The vault can update itself from signed GitHub releases, triggered from the
web UI (Updates page), `jaword update apply vX.Y.Z`, or the MCP tool
`vault_update_apply`.

- `scripts/release.sh vX.Y.Z` bumps the version and pushes a tag. GitHub
  Actions builds the binaries, signs each one with an SSH signing key
  (`ssh-keygen -Y sign`) held in a repository secret, and publishes the
  release. The matching public key is in `deploy/release_signers`.
- The vault process only drops a request file. A separate root helper
  (`deploy/jaword-updater`) downloads the release, verifies the signature
  against `/etc/jaword/release_signers`, refuses downgrades, installs, and
  rolls back if the new version does not start.
- The signature covers the version and file name, so an old release cannot be
  replayed as a new one.
- No signers file means updates are off.
- After an update the vault restarts **sealed**. A human unseals it.

Whoever can push a tag to the release repository can replace the code of
every vault that trusts its key. Protect that account, or sign releases
yourself with a key that needs a human approval per signature and trust
only that key in `/etc/jaword/release_signers`.

## Signing in

- **The owner** signs in to the web UI with the passphrase alone. It unseals
  the vault if it is sealed and starts an admin session that lasts 12 hours
  or until sign-out. Anyone who knows the passphrase can already decrypt the
  vault, so a second secret on top added a step and no protection.
- **Agents, scripts and people given limited access** use an access token.
  Tokens work only while the vault is unsealed and can be scoped and revoked.

Passphrase guesses are throttled the same way as unseal: one at a time, a
memory-hard key derivation per try, a delay on failure, and a per-address
failure limit.

## Usernames

`jaword username` makes up a username such as `quietfalcon482`: two short
words and three digits, so it is not your name and not reused from another
site. `--sep .`, `--capitalize`, `--digits N` and `--random --length N`
change the shape; `jaword new ... --gen-username` makes one for a new login.
The web UI has the same button inside the Username field, and agents get
`username_generate` over MCP. Usernames are not secret and nothing is stored
until you save the login.

## Cards and gift cards

Payment cards and gift cards are items like any other, with two differences.

- The number, security code and PIN are the sealed value. A gift card can
  carry all three plus an expiry, for prepaid cards that work like payment
  cards. What can be seen
  without revealing (brand, last four digits, expiry, balance) is worked out
  by the vault from the number, so a client cannot mislabel a card.
- A gift card keeps a ledger. The balance is the starting amount plus every
  entry, and an agent that may edit details can record spending without ever
  seeing the number. The ledger is bookkeeping: it does not move money or
  check the balance with the store.

```bash
jaword card new personal/cards/everyday --title "Everyday Visa" --exp 08/29
jaword gift new personal/gift/bookshop --merchant Bookshop --balance 50
jaword gift new personal/gift/prepaid --merchant Visa --balance 100 --exp 06/31
jaword gift spend personal/gift/bookshop 12.34 --note "two paperbacks"
jaword gift balance personal/gift/bookshop
```

Numbers are typed at a hidden prompt, never passed as arguments. Over MCP,
agents get `gift_card_record`; there is no tool that adds or reveals a card.
Card numbers cannot be generated or rotated. Having an agent pay with a
stored card needs a browser extension that fills the page after a human
approves, which is not built yet.

## People and addresses

An item of kind `identity` holds one person or one place: your home details,
your work address, a spouse, a relative. Keep as many as you need.

- Name, email, phone, birthday, company and address are plain details. Any
  token that may list the item can read them, because an agent has to read an
  address to use it. Scope tokens by folder to limit whose details an agent
  sees.
- Passport, licence and ID numbers are the sealed value. Agents see that one
  is on file, never the number, and cannot add one.

```bash
jaword person new people/me-home --title "Me, home" --name "..." --line1 "..." --city ... --state CA --zip ...
jaword person new people/me-work --title "Me, work" --company "..." --line1 "..."
jaword person edit people/me-home --phone 555-0100
jaword person new people/me-ids --title "My IDs" --private Passport --private "Driver's license"
jaword person ls
```

Over MCP: `person_list` returns everyone the token may see, `person_save`
creates or updates details.

## Browser extension

`extension/` is a browser extension for Chrome, Edge and Brave (Firefox is
included in the manifest but untested). It fills logins, cards, gift cards and
people's details from the vault into the page you are on, and lets an agent
ask for a fill that you approve.

Install it for yourself: open `chrome://extensions` (or `brave://extensions`,
`edge://extensions`), turn on Developer mode, choose Load unpacked and pick
the `extension` folder. Then tell the vault to accept it and restart the vault:

```
JAWORD_ALLOWED_ORIGINS=chrome-extension://jklacokgmcjckekegoenbmdjllikafdh
```

That ID is fixed by the key in `extension/manifest.json`. Listing an origin
grants nothing by itself: every call still needs a session or a token.

How it behaves:

- It runs on a page only after you click its icon. It has no standing access
  to the sites you visit; it asks first if a payment form sits in a frame
  from another company.
- You unlock it with the vault passphrase. The session lives in memory, ends
  when the browser closes or after 12 hours, and can find and fill items and
  save a new login. It cannot edit, delete or administer anything.
- A login saved for one site needs a second, deliberate click to be filled on
  another.
- Items with no form to fill (API keys, notes) get a copy button.

### Agents asking for a fill

An agent calls the MCP tool `fill_request` with the item, the site and, for a
payment, the amount. The request shows up in the extension (the icon gets a
badge); you approve or decline; the extension fills the page; the agent is
told only how it ended. Requests last two minutes, the extension refuses when
the open tab is not the site the agent named, and every request and outcome
is in the audit log.

If no browser with the extension is signed in, nothing can fill the page.
The vault tells the agent so, and the tool gives up after a few seconds with
`no_browser` and takes its request back, instead of waiting out the two
minutes.

Who has to ask, and who does not:

- **An agent with the `autofill` permission** gets logins, cards, gift cards
  and details filled at once, with no prompt. An admin switches it on per
  agent token on the Tokens page ("Fill without asking"); it follows the
  token's folders. A login still goes only to the site it was saved for; on
  any other site the owner is asked.
- **Every other agent** waits for approval. Ticking "Always allow" while
  approving keeps that agent, item and site as a standing rule on the item
  (for a card, up to the amount in that request).
- **One approval covers the rest of the same sign-in** for ten minutes, so a
  site that asks for the username and then the password is one decision.
- **A person's details** fill without a prompt: the agent can read them
  anyway.

Filling without a click needs the extension to have standing access to the
site ("Allow on all sites" in the popup, or per site when you tick "Always
allow"). It looks through every open tab on the site the agent named, the
front one first, and fills the first whose page has the right boxes, so an
agent working in a background tab is found.

Two limits to know. The value never comes back from the vault, but an agent
that also drives the browser can read a password off the page once it is
filled, so give `autofill` only to agents you trust. And a card amount is the
agent's own statement: the vault cannot read the total on a page.

The extension has three test pages; serve the repository over a local web
server and open them. `tests/extension/background-harness.html` runs the real
background worker against canned requests. `tests/extension/test.html` checks the fill logic on
sample forms. `tests/extension/popup-harness.html` runs the real popup with a
stand-in for the browser's extension API, which catches scripts that fail to
load and screens that fail to draw.

## Not built yet

Safari extension, a store listing for the browser extension, mobile apps, passkey login, auto-unseal, built-in drivers
for specific APIs (Proxmox, Gitea, Cloudflare), Windows service packaging
(the CLI already builds for Windows; the server's signal handling is
Unix-only).

## License

Apache-2.0. See [LICENSE](LICENSE).
