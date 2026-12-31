# Configuration & Environment Variables

This document is the single reference for every option that the open‑source
RustDesk server binaries (`hbbs`, `hbbr`) understand: command‑line flags,
environment variables, and configuration files.

> **TL;DR** — For most people the command‑line flags shown by `hbbs --help` /
> `hbbr --help` are all you need. Environment variables are an alternative way to
> set the same options, plus a handful of extra tuning knobs that have no flag.

---

## How configuration is loaded

Both servers read their configuration from the following sources. For
**`hbbs`** the order of precedence, from highest to lowest, is:

1. **Command‑line flag** (e.g. `-p 21116`, `-k mykey`)
2. **`--config <file>`** — an INI file passed with `-c`/`--config`
3. **`.env`** — an INI file named `.env` in the working directory
4. **Inherited process environment** — variables exported before launch

A value set by a higher source overrides the same value from a lower one. Under
the hood every source is turned into a process environment variable, and the
code then reads that variable — so "flag", "config file" and "env var" are just
three ways to set the same thing.

For **`hbbr`** the precedence is: **flag** (`-b`, `-p`, `-k`) → **`.env`** →
**inherited environment**.

`RUST_LOG` is an exception to these rules. Both binaries initialize logging
before loading `.env` (or `hbbs`'s `--config` file), so `RUST_LOG` must be set
in the inherited process environment.

---

## `hbbs` — ID / rendezvous server

| Variable | CLI flag | Default | Description |
|---|---|---|---|
| `KEY` | `-k`, `--key` | `-` | Public key clients must use, a base64 secret key, or `-` / `_` to load or generate a key pair (`id_ed25519`, `id_ed25519.pub`). `-` and `_` have the same behavior, so explicitly passing `-k _` to `hbbs` is unnecessary. An explicitly empty value disables key validation; see [Keys](#keys-and-encryption). |
| `BIND` | `-b`, `--bind` | all interfaces | **Available since 1.1.17.** Local IPv4 or IPv6 address on which all `hbbs` TCP, UDP, and WebSocket listeners bind. This does not change the addresses advertised to clients. Supported by `--config`, `.env`, and the inherited environment. |
| `PORT` | `-p`, `--port` | `21116` | Main TCP/UDP listening port. `hbbs` also binds `PORT-1` (NAT type test) and `PORT+2` (WebSocket). |
| `RELAY-SERVERS` | `-r`, `--relay-servers` | *(empty)* | Optional relay server override handed to clients, as comma-separated `host` or `host:port` values. Leave empty when `hbbr` uses the same address as `hbbs` and the standard port `21117`; clients derive it automatically. Set this only when the relay uses a different IP/hostname or a non-standard port. |
| `RMEM` | `-M`, `--rmem` | `0` (system default) | UDP receive‑buffer size in bytes. Raise the OS limit first: `sudo sysctl -w net.core.rmem_max=52428800`. |
| *(config file)* | `-c`, `--config` | *(none)* | Path to an extra INI config file (see precedence above). |
| `TEST_HBBS` 🅴 | *(none)* | *(auto)* | UDP self‑test target checked at start‑up. Set to `no` to skip the check (useful behind some NATs/proxies), or to an explicit `host:port`. |
| `ALWAYS_USE_RELAY` 🅴 | *(none)* | `N` | `Y` forces every session through a relay (disables direct/hole‑punched connections). At runtime, send `always-use-relay Y` or `always-use-relay N` to the `hbbs` [loopback console](#runtime-console). |
| `DB_URL` 🅴 | *(none)* | `./db_v2.sqlite3` | Path/URL of the SQLite database file. See [Database](#database). |
| `MAX_DATABASE_CONNECTIONS` 🅴 | *(none)* | `1` | Size of the SQLite connection pool. |
| `MAX_PUNCH_REQUESTS` 🅴 | *(none)* | `100000` | Number of punch-request records kept in memory for the `punch-requests` [console](#runtime-console) command; the oldest is dropped when full. `0` disables recording. |
| `MAX_MESSAGE_KB` 🅴 | *(none)* | `64` | Largest message, in KiB, that `hbbs` accepts on its TCP and WebSocket listeners; a connection that sends a bigger one is dropped. Capped at `65536`. The default fits an online-status query for about 5000 standard 9–10 digit IDs, fewer with long custom IDs; a client whose query is too big shows no online status. |

🅴 = set through the inherited process environment.

> `PORT_FOR_API` / `KEY_FOR_API` are only used by RustDesk Server **Pro** and its
> API; they have no effect in the open‑source server.

---

## `hbbr` — relay server

| Variable | CLI flag | Default | Description |
|---|---|---|---|
| `KEY` | `-k`, `--key` | *(empty)* | The empty default intentionally disables relay key validation, avoiding key-pair setup and mismatch failures. To enable relay key validation, use the same non-empty key as `hbbs`; `-` / `_` have the same behavior and load or generate a key pair. An empty key allows clients without a matching key to use the relay, so choose this tradeoff deliberately on an exposed server. |
| `BIND` | `-b`, `--bind` | all interfaces | **Available since 1.1.17.** Local IPv4 or IPv6 address on which the relay TCP and WebSocket listeners bind. Supported by `.env` and the inherited environment; `hbbr` does not support `--config`. |
| `PORT` | `-p`, `--port` | `21117` | Relay listening port. `hbbr` also binds `PORT+2` for WebSocket relay. **Note:** when set via the `PORT` env var (not `-p`), `hbbr` listens on `PORT + 1`, so a shared `PORT=21116` makes `hbbs`=21116 and `hbbr`=21117. |

### Relay bandwidth / QoS

These have no CLI flag and can also be changed through the `hbbr`
[loopback console](#runtime-console) (`tb`, `sb`, `ls`, `dt`, `t`, …; send `h`
for help).

| Variable | Default | Unit | Description |
|---|---|---|---|
| `SINGLE_BANDWIDTH` | `128` | Mb/s | Normal maximum bandwidth for each relay connection. |
| `TOTAL_BANDWIDTH` | `1024` | Mb/s | Aggregate bandwidth cap shared by all relay connections. |
| `LIMIT_SPEED` | `32` | Mb/s | Per-connection cap applied after a connection is downgraded, and to IPs in `blacklist.txt`. |
| `DOWNGRADE_THRESHOLD` | `0.66` | ratio (0–1) | Fraction of `SINGLE_BANDWIDTH` that a connection's lifetime-average throughput must exceed to trigger downgrade. |
| `DOWNGRADE_START_CHECK` | `1800` | seconds | Delay before a connection becomes eligible for the lifetime-average downgrade check. |

Downgrade is decided independently for each connection; it does **not** check
aggregate relay congestion. After `DOWNGRADE_START_CHECK`, a connection is
capped to `LIMIT_SPEED` once its average throughput since it started exceeds
`SINGLE_BANDWIDTH * DOWNGRADE_THRESHOLD`. A lone transfer can therefore be
downgraded even when the relay is otherwise idle. `TOTAL_BANDWIDTH` is a
separate aggregate cap.

These may also be placed in `.env` using the uppercase spellings shown above
(e.g. `SINGLE_BANDWIDTH=256`).

### Blocklists / blacklists (files, not env vars)

`hbbr` reads two optional files from its working directory at start‑up:

* **`blacklist.txt`** — IPs that are **bandwidth‑limited** (one IP per line;
  anything after the first space on a line is ignored).
* **`blocklist.txt`** — IPs that are **refused** outright.

Both can also be edited live through the `hbbr` loopback console (`ba`/`br`,
`Ba`/`Br`).

### Runtime console

The runtime consoles are TCP command transports built into the services; they
are not `rustdesk-utils` commands or interactive standard-input consoles. A
connection from a loopback address is treated as a single console command:

```bash
# hbbs: toggle forced relay on PORT-1 (21115 by default)
printf 'always-use-relay Y' | nc 127.0.0.1 21115

# hbbr: list commands on its relay PORT (21117 by default)
printf 'h' | nc 127.0.0.1 21117
```

Use the corresponding configured ports if you changed `PORT`.

---

## Database

At runtime the database location comes from **`DB_URL`** (default
`./db_v2.sqlite3`). If unset, `hbbs` creates the SQLite file in its working
directory.

> **Do not confuse `DB_URL` with `DATABASE_URL`.** The `DATABASE_URL` entry in
> the repository's `.env` is used **only at compile time** by `sqlx` to check SQL
> queries; it is **not** read by the running server. Setting `DATABASE_URL` on a
> running server has no effect — use `DB_URL`.

---

## Logging

Both binaries use `flexi_logger`, which honours the standard **`RUST_LOG`**
environment variable (default level `info`). Set it in the process environment
before launching the binary. A value in `.env` or `hbbs`'s `--config` file is
loaded too late and has no effect on logging.

```bash
RUST_LOG=debug hbbs
```

---

## Keys and encryption

The `KEY` / `-k` value can be:

* a **public key** string — clients must present the matching key;
* a **base64‑encoded 64‑byte secret key** — the server derives the public key
  from it;
* **`-` or `_`** — the server loads a key pair from the working directory or
  generates one on first start, writing `id_ed25519` (private) and
  `id_ed25519.pub` (public);
* **empty** — key validation is disabled. `hbbs` still loads or generates key
  files for signing but deliberately leaves its active validation key empty;
  `hbbr` neither loads nor generates a key. Both services then accept clients
  without validating a key. This is the intentional `hbbr` default; use a
  non-empty value when relay key validation is required.

`hbbs` defaults to `-`, so it already loads or generates a key pair without an
explicit `-k _`. `hbbr` intentionally defaults to an empty key to avoid
key-pair setup and mismatch failures. Leave it empty for the default mode
without key validation. To enable relay key validation, give it the same
non-empty key as `hbbs`; both services can reuse key material from a shared
working directory. The `_` value is not a stricter mode than `-` in the current
implementation.

To supply your own key pair, place `id_ed25519` and `id_ed25519.pub` in the
process's **current working directory** before first start. That directory may
differ from the directory containing the executable. For the supervisor Docker
image, the working directory is `/data`.

---

## Docker image variables

The supervisor image (`rustdesk/rustdesk-server-s6`) starts both binaries with
s6 and adds a few convenience variables handled by its service scripts, **not**
by `hbbs`/`hbbr` directly:

| Variable | Default | Description |
|---|---|---|
| `RELAY` | `relay.example.com` | Passed to `hbbs` as `-r $RELAY` (your public address). |
| `ENCRYPTED_ONLY` | `0` | `1` adds `-k _` to both servers. This is redundant for `hbbs`, whose default is `-`, and opts `hbbr` into key validation instead of its intentional empty default. |
| `KEY_PUB` | *(unset)* | If set, written to `/data/id_ed25519.pub` on first start. |
| `KEY_PRIV` | *(unset)* | If set, written to `/data/id_ed25519` on first start. Provide **both** `KEY_PUB` and `KEY_PRIV`, or neither. |

Any variable from the tables above can also be passed straight through the
container's environment (e.g. `-e ALWAYS_USE_RELAY=Y`, `-e RUST_LOG=debug`).

The classic scratch image (`rustdesk/rustdesk-server`) contains only the
binaries and does **not** implement `RELAY`, `ENCRYPTED_ONLY`, `KEY_PUB`, or
`KEY_PRIV`; those variables are ignored by that image.

---

## Examples

### Command line — non-standard ports

```bash
# Tell clients where the relay listens because it is not using port 21117.
hbbs -p 22116 -r rustdesk.example.com:22117
hbbr -p 22117
```

### `.env` file (working directory)

```ini
# Non-standard ports shared by both binaries; hbbr listens on PORT+1.
relay-servers=rustdesk.example.com:22117
PORT=22116
```

### docker-compose

```yaml
services:
  rustdesk-server:
    image: rustdesk/rustdesk-server-s6:latest
    environment:
      - RELAY=rustdesk.example.com:21117
      - ALWAYS_USE_RELAY=Y
      - RUST_LOG=info
      - SINGLE_BANDWIDTH=256
    ports:
      - "21115:21115"
      - "21116:21116"
      - "21116:21116/udp"
      - "21117:21117"
      - "21118:21118"
      - "21119:21119"
    volumes: ["./data:/data"]
    restart: unless-stopped
```

### systemd

```ini
[Service]
Environment=ALWAYS_USE_RELAY=Y
Environment=RUST_LOG=info
ExecStart=/usr/bin/hbbs
```

---

## Port reference

| Port | Proto | Server | Purpose |
|---|---|---|---|
| 21114 | TCP | hbbs | Account login / address book API (`PORT-2`, see below) |
| 21115 | TCP | hbbs | NAT type test (`PORT-1`) |
| 21116 | TCP + UDP | hbbs | ID registration / rendezvous / hole punching (`PORT`) |
| 21117 | TCP | hbbr | Relay (`hbbr PORT`) |
| 21118 | TCP | hbbs | WebSocket rendezvous (`PORT+2`) |
| 21119 | TCP | hbbr | WebSocket relay (`hbbr PORT+2`) |

Ports 21118/21119 are only needed for the web client; you can omit them
otherwise.

---

## Account API (personal organization)

`hbbs` also serves the account-login and address-book API that the RustDesk
Flutter client already implements. It listens on `PORT-2` (21114 by default).
A private client has only this API address compiled in; **every other
connection setting (hbbs public key, rendezvous host, relay host) is delivered
by the API in the login / session-restore response**, so moving or rotating
servers never requires rebuilding the installer.

| Variable | Default | Description |
|---|---|---|
| `API_PORT` | `PORT-2` (21114) | Listening port of the account API. |
| `API_TLS_CERT` | *(none)* | PEM certificate chain for HTTPS. Must be configured together with `API_TLS_KEY`. Use a certificate trusted by client devices (public CA or an internal CA installed in their trust store). |
| `API_TLS_KEY` | *(none)* | PEM private key matching `API_TLS_CERT`. Restrict file permissions and back it up securely. When both are unset the API warns and serves plain HTTP. |
| `API_SECRET` | *(generated)* | Secret used to sign access tokens. When unset, a random key is written to `api_secret.key` in the working directory. Keep this file when deploying, otherwise existing tokens are invalidated. |
| `API_ADMIN_USER` | `admin` | Bootstrap account name, created only when the account table is empty. |
| `API_ADMIN_PASSWORD` | *(none)* | When set and no account exists, creates the bootstrap admin account on startup. Easiest Docker bootstrap (no CLI binary required); remove it again after the first start and avoid keeping a password in the environment long-term. |
| `API_REGISTER_TOKEN` | *(none)* | Invitation code that enables self-service account creation. **Empty (default) means registration is closed.** When set, `GET /register` serves a sign-up page and `POST /api/register` accepts new accounts only with a matching token. |
| `API_RENDEZVOUS_SERVER` | *(derived)* | hbbs (ID/rendezvous) host delivered on login and applied to `custom-rendezvous-server`. Defaults to the host part of `-r` / `--relay-servers` (`RELAY` in Docker). Set explicitly when hbbs uses a non-default port or lives on another host. |
| `API_RELAY_SERVER` | *(derived)* | hbbr host delivered on login and applied to `relay-server`. Defaults to `-r` / `--relay-servers` (`RELAY`), and to `API_RENDEZVOUS_SERVER` when that is also empty. |

### Login-delivered client configuration

`/api/login`, `/api/register` (when enabled) and `/api/currentUser` return
three extra fields besides the token and user payload:

```json
{
  "key": "<contents of id_ed25519.pub>",
  "rendezvous_server": "rd.example.com",
  "relay_server": "rd.example.com:21117"
}
```

The Flutter client writes them to `key`, `custom-rendezvous-server` and
`relay-server` in one `mainSetOptions` call; `CheckIfRestart` then restarts the
rendezvous mediator so the values take effect immediately. Upstream clients
ignore unknown fields, so responses remain compatible.

`key` always comes from the real key pair hbbs uses, so rotating
`id_ed25519` / `id_ed25519.pub` under `/data` and restarting hbbs is enough —
clients pick up the new key at their next login or session restore. The two
host fields come from `API_RENDEZVOUS_SERVER` / `API_RELAY_SERVER`, falling
back to `-r` / `--relay-servers`. **With the standard Docker `RELAY` setting no
extra configuration is needed.** When neither is set, the two fields are
omitted (never sent as `""`) and the client derives them from its baked-in API
address: same host, default hbbs 21116 and relay 21117 ports. A deployment
that configures only one domain therefore still comes online; hbbs logs a
warning in that case. `GET /api/health` echoes `key`, `rendezvous_server` and
`relay_server` so an operator can verify what clients receive with one curl.

### Custom numeric device IDs

Upstream hbbs answers a TCP `RegisterPk` (the "Change ID" request) with
`NOT_SUPPORT`, because custom IDs are a Pro feature. This server implements it:
the client proves ownership with the machine uuid of its current ID, then the
new ID is validated, checked for collisions, and applied to the in-memory peer
map, the `peer` table and the account `api_device` table in one step.

Private-build clients only accept **digits, 6-16 characters** for a custom ID
(upstream keeps its letter-prefixed rule). The server enforces the same rule
and returns `INVALID_ID_FORMAT`, `ID_EXISTS` or `UUID_MISMATCH` on failure.
Changing an ID keeps the address book aligned, so no stale offline device is
left behind.

### Creating accounts

There are three channels; the first is the day-to-day one for an organization.

**1. Self-service sign-up (recommended for members).** Set an invitation code
on hbbs and hand out the link together with the code:

```bash
# in the hbbs environment
API_REGISTER_TOKEN=join-my-org
# registration page: https://<host>:21114/register
```

The Flutter client shows a **创建账号** entry on its login dialog in a private
build (the URL is injected by `private_build.py`). Members fill in username,
password (at least 8 characters) and the invitation code; the account is
created immediately with `is_admin = false`. No client-side code or extra
service is needed. Rotate or clear `API_REGISTER_TOKEN` to close the channel.
Requests are throttled per source IP (5 failures / 5 minutes), with username
and password validation before anything is written.

```bash
# scripting / automation
curl -sk -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"a-strong-password","token":"join-my-org"}' \
  https://<host>:21114/api/register
```

**2. Admin CLI**. `rustdesk-utils` is a compiled binary (`cargo build
--release`, or the GitHub Release tarball) and is **not** a system command or
part of `$PATH`, so `rustdesk-utils: command not found` is expected on a plain
shell. Use its path, or copy it to `/usr/local/bin` first:

```bash
# bare-metal, from the build directory / extracted release tarball
./target/release/rustdesk-utils adduser alice 'a-strong-password'   # create
./target/release/rustdesk-utils listusers                           # list
./target/release/rustdesk-utils passwd alice 'new-password'          # change
sudo install -m 755 target/release/rustdesk-utils /usr/local/bin/     # optional
```

The local Docker image only ships `rustdesk-utils` if you copied the binary
into `docker/rootfs/usr/bin/` before `docker build` (the Dockerfile does
`COPY rootfs /` and no binary is tracked in git). Once it is in the image:

```bash
docker exec -w /data hbbs rustdesk-utils adduser alice 'a-strong-password'
```

Note that `rustdesk-utils` reads `DB_URL`, so in the container use `-w /data`
(or set `DB_URL=/data/db_v2.sqlite3`) to reach the same database as hbbs.

**3. One-shot bootstrap** on a fresh deployment: `rustdesk-utils init
[username] [password]` (generates a random password when omitted) or
`API_ADMIN_USER` / `API_ADMIN_PASSWORD`, which create the first account only
when the table is empty. **For Docker this environment-variable bootstrap is
the simplest option**: it needs no CLI binary at all, and after the first
login you can manage every account from `https://<host>:21114/admin`.

The client reports its own `id`, `uuid` and `deviceInfo` on `POST /api/login`
and `POST /api/currentUser`. Every device is (re)assigned to the account that
logged in, and `POST /api/ab/peers` returns exactly those devices. After the
first successful connection with "remember password", the client syncs its
connection hash through `PUT /api/ab/peer/update/<guid>`; from then on any
device of the same account connects without typing a password.

Endpoints: `/register` (sign-up page), `/admin` (admin console page), `/api/register`,
`/api/login`, `/api/login-options`, `/api/currentUser`, `/api/logout`,
`/api/ab/*`, `/api/heartbeat`, `/api/admin/*`, plus the group-tab endpoints
`/api/device-group/accessible` (always empty), `/api/users` and `/api/peers`
(same account/device visibility as the address book). These three exist because
the desktop client's group tab always queries them; a 404 with an empty body
would be jsonDecode'd by Dart and shown as "HTTP 404, FormatException:
Unexpected end of input". Tokens are JWTs valid for 30 days and are revoked on
logout.

New tables in the same SQLite database: `api_user`, `api_device`, `api_token`.

### Administration console

Open `https://<host>:21114/admin` and sign in with any account whose
`is_admin` is true (the first account created by `rustdesk-utils init` /
`API_ADMIN_PASSWORD` is an admin). **There is no extra service, port, secret or
environment variable**: the page is served by hbbs itself and authenticates
through the normal `/api/login`, so it inherits the existing TLS setup, login
rate limiting and the `api_token` revocation used by the client.

Two permission levels:

| Role | Address book | Console |
|---|---|---|
| Normal account | Only the devices assigned to it | No access (HTTP 403 on `/api/admin/*`) |
| Admin (`is_admin = 1`) | **Every device in the organization** | Full management |

Granting the admin role is therefore the "all permissions" switch: the admin
account can see and control all PCs from the RustDesk client's address book
without any per-device assignment. All `/api/admin/*` handlers re-check the
role on every request; loading the HTML page grants nothing by itself.

What the console can do:

- Overview: account count, admin count, device count, online device count.
- List all accounts and all registered devices (RustDesk ID, hostname / OS,
  owning account, online status, last online, alias, note, remembered-password
  flag).
- Create accounts (optionally directly as admin), change passwords and display
  names, grant / revoke the admin role, force-logout an account (delete all its
  tokens), delete an account.
- Freely assign any device to any account, and edit aliases / notes or remove a
  device record. A removed or re-assigned device re-registers automatically at
  its next login, so no device is ever permanently lost.

Guard rails: an admin cannot delete itself, revoke its own admin role, or
remove the last remaining admin; deleting an account also removes its tokens
and device rows. Management endpoints:

```
GET  /api/admin/overview
GET  /api/admin/users
GET  /api/admin/devices
POST /api/admin/user/create
POST /api/admin/user/:id/update      { password?, display_name?, is_admin? }
POST /api/admin/user/:id/delete
POST /api/admin/user/:id/revoke
POST /api/admin/device/:id/update    { user_id?, alias?, note? }
POST /api/admin/device/:id/delete
```

### HTTPS and login protection

For anything outside a trusted lab network, enable TLS directly in hbbs:

```bash
API_TLS_CERT=/etc/rustdesk/tls/fullchain.pem \
API_TLS_KEY=/etc/rustdesk/tls/privkey.pem \
hbbs -r rd.example.com:21117
```

Then build the client with `python private_build.py --host rd.example.com --api https://rd.example.com:21114`.
The certificate hostname must match the API hostname. A self-signed certificate
is useful for a smoke test, but normal clients will reject it unless its CA is
installed in the operating system trust store. Do not disable certificate
validation in production.

Login attempts are limited to five failures per source IP and per username in a
rolling one-hour window; exceeding the limit returns HTTP 429 and blocks that
key for five minutes. Successful login clears the counters. State is in memory,
so a service restart resets it; this is brute-force protection, not a durable
account-lockout policy. Bcrypt verification runs on a blocking worker pool so
password checks do not stall the async API workers.

Device online status comes from hbbs's `peer` table. Before the first hbbs
registration it falls back to the informational `/api/heartbeat` timestamp,
with a two-minute timeout. Heartbeats are unauthenticated and must never be
used for authorization.
