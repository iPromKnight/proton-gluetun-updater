# proton-gluetun-updater

A small Go 1.26 service that authenticates against the ProtonVPN API, fetches
the current server list, and writes it into Gluetun's `servers.json` format —
letting Gluetun discover new ProtonVPN servers without giving it your Proton
credentials directly.

## Credit

This project is a Go port of the original Python implementation
[**warrentc3/proton-gluetun-updater**](https://github.com/warrentc3/proton-gluetun-updater)
by **[@warrentc3](https://github.com/warrentc3)**. All of the design — the
Gluetun output format, the filter semantics, the dashboard layout, the YAML
config, the schedule jitter, the cache rotation — comes from that work.
Big thanks to warrentc3 for figuring out what Gluetun actually wants and
publishing the reference implementation under MIT.

This Go port aims for **byte-for-byte behaviour parity** with the Python
original for everything except the SRP authentication itself, which still
runs in Python via a small subprocess sidecar (`auth_helper.py`). The
motivation is purely packaging: a single static Go binary at the entrypoint,
smaller artefacts, faster start, no full Python runtime needed for the main
service.

Released under the **MIT License** — same as the original. See
[`LICENSE.md`](./LICENSE.md) for the dual copyright notice.

## Architecture

```
┌────────────────────────────────────────────────────────────┐
│                  cmd/updater (Go binary)                   │
│                                                            │
│  ┌────────┐  ┌──────────┐  ┌──────────┐  ┌─────────────┐   │
│  │  HTTP  │  │ Scheduler│  │ Storage  │  │  Transform  │   │
│  │ server │◀▶│  loop    │◀▶│ atomic   │◀▶│  pure logic │   │
│  └────────┘  └──────────┘  └──────────┘  └─────────────┘   │
│       ▲           │                                        │
│       │           │   only on cold-start / session expiry  │
│       │           ▼                                        │
│  ┌────┴─────┐  ┌──────────────────┐                        │
│  │  Broker  │◀─┤  os/exec helper  │                        │
│  └──────────┘  └────────┬─────────┘                        │
└──────────────────────────┼─────────────────────────────────┘
                           │ JSON over stdin/stdout
                           ▼
                  ┌────────────────────┐
                  │  auth_helper.py    │
                  │   (proton-core)    │
                  └────────────────────┘
```

**Why a Python sidecar?** ProtonVPN's API uses SRP-6a with a custom modulus and
challenge flow. The `proton-core` Python library already implements this
correctly and we don't want to reimplement SRP in Go. So the Go binary handles
orchestration, scheduling, the dashboard, and file I/O; it spawns
`auth_helper.py` only when a fresh session token is required.

The session token returned by the helper is cached at
`$STORAGE_FILEPATH/proton/.session.json` (mode 0600) and reused for subsequent
fetches. Plain JSON, no encryption — the file already lives inside the
container's storage volume and the simpler approach matches the Python's
implicit "session is in-memory only" trust model.

## Differences from the [Python original](https://github.com/warrentc3/proton-gluetun-updater)

These are pure orchestration / packaging differences; the user-visible
behaviour is the same.

| Aspect                | Python                                | Go port                                              |
| --------------------- | ------------------------------------- | ---------------------------------------------------- |
| SRP auth              | inline (`proton-core` in main loop)   | subprocess (`auth_helper.py`)                         |
| Session reuse         | held in process memory                | persisted to `.session.json` at 0600                  |
| Web framework         | hand-rolled asyncio HTTP parser       | `net/http` with Go 1.22+ method patterns             |
| Logging               | bare `print(..., file=sys.stderr)`    | `log/slog` text handler                              |
| YAML                  | PyYAML                                | `gopkg.in/yaml.v3`                                   |
| IPv6 probe            | inline `socket.AF_INET6 + connect()`  | `net.Dialer{}.Dial("udp6", ...)`                     |
| 2FA broker            | `asyncio.Queue(maxsize=1)`            | buffered channel + `sync.Mutex` for the waiting flag |

Output file format, env-var contract, endpoint contracts, statistics payload,
sort order, deduplication rules, schedule jitter, and the YAML config header
comment are all identical.

## Environment variables

Identical to the [Python original](https://github.com/warrentc3/proton-gluetun-updater)
(parity is non-negotiable).

| Variable                | Required | Default     | Description                                                                                                                      |
| ----------------------- | -------- | ----------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `PROTON_USERNAME`       | Yes\*    | —           | Proton account username. Can be omitted when `/run/secrets/proton_username` is mounted.                                          |
| `PROTON_PASSWORD`       | Yes\*    | —           | Proton account password. Can be omitted when `/run/secrets/proton_password` is mounted.                                          |
| `STORAGE_FILEPATH`      | Yes      | —           | Directory for output files. May also point at a file (e.g. `/gluetun/servers.json`); the parent directory is inferred.           |
| `WEB_HOST`              | No       | `127.0.0.1` | Dashboard bind address. Set to `0.0.0.0` to expose inside Docker.                                                                |
| `WEB_PORT`              | No       | `8080`      | Dashboard port.                                                                                                                  |
| `AUTO_FETCH`            | No       | `off`       | `off` (run once, fetch manually) or `on` (recurring fetch with session keep-alive).                                              |
| `DEFER_AUTH`            | No       | `off`       | When truthy, skip auth at startup — idle until first manual Fetch Now. Useful for debugging without hitting Proton.              |
| `GLUETUN_SERVERS_JSON`  | No       | `none`      | `none`, `replace`, or `update`.                                                                                                  |
| `IP6`                   | No       | `exclude`   | `include`, `exclude`, or `only`.                                                                                                 |
| `SECURE_CORE`           | No       | `include`   | `include`, `exclude`, or `only`.                                                                                                 |
| `TOR`                   | No       | `include`   | `include`, `exclude`, or `only`.                                                                                                 |
| `FREE_TIER`             | No       | `include`   | `include`, `exclude`, or `only`.                                                                                                 |

These additional knobs are Go-port-specific (no equivalent in Python because
SRP runs in-process there):

| Variable           | Default                    | Description                                  |
| ------------------ | -------------------------- | -------------------------------------------- |
| `AUTH_HELPER_PATH` | `auth_helper.py` next to binary | Override path to `auth_helper.py`.            |
| `PYTHON_BIN`       | `python3`                  | Python interpreter to use for the helper.    |

## Building

```sh
go build ./...
```

Run the unit tests:

```sh
go test ./...
```

Build the container image:

```sh
docker build -t proton-gluetun-updater:go .
```

## Running locally

```sh
export STORAGE_FILEPATH=/tmp/gluetun
export PROTON_USERNAME=...
export PROTON_PASSWORD=...
export AUTH_HELPER_PATH="$PWD/auth_helper.py"
mkdir -p "$STORAGE_FILEPATH"
pip install "proton-core @ git+https://github.com/ProtonVPN/python-proton-core.git@v0.7.0"
go run ./cmd/updater
```

Then open <http://127.0.0.1:8080>.

## Output files

| File                                                     | Description                                                                                                       |
| -------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `$STORAGE_FILEPATH/servers-proton.json`                  | Always written. ProtonVPN servers in Gluetun custom-provider format.                                              |
| `$STORAGE_FILEPATH/servers.json`                         | Written only when `GLUETUN_SERVERS_JSON` is `replace` or `update`.                                                |
| `$STORAGE_FILEPATH/proton/serverlist.<timestamp>.json`   | Raw API cache (up to 3 files kept). Reused on restart if under 12 hours old.                                      |
| `$STORAGE_FILEPATH/proton/config.yaml`                   | Persistent filter configuration. Edited via the dashboard or directly.                                            |
| `$STORAGE_FILEPATH/proton/.session.json`                 | Opaque Proton session blob, mode 0600. Lets the Go binary skip SRP auth on subsequent fetches until expiry.        |

## Security notes

- The dashboard has **no authentication**. Default bind is `127.0.0.1`; set
  `WEB_HOST=0.0.0.0` only when you control access via reverse proxy / Docker
  port binding.
- `.session.json` contains a valid Proton API session token. It's stored at
  0600 in the container's volume. Treat the volume as sensitive — the same
  rule that already applies to Gluetun's WireGuard keys in `servers.json`.
- The request body cap (512 bytes) is preserved from the
  [Python original](https://github.com/warrentc3/proton-gluetun-updater) as a
  DoS safeguard.

## License

MIT — same terms as the
[Python original](https://github.com/warrentc3/proton-gluetun-updater) by
[@warrentc3](https://github.com/warrentc3). The [`LICENSE.md`](./LICENSE.md)
file carries both copyright notices.
