# AGENTS.md

## Overview

Go module `github.com/tgulacsi/imapclient`: helpers for talking to IMAP4rev1
servers, plus Office 365 / Microsoft Graph mail clients and command-line tools.

- **Root package** (`package imapclient`): legacy client built on
  `github.com/emersion/go-imap` v1 (`client.go`, `loop.go`, `cram.go`).
- **`v2/`** (`package imapclient`, import path `.../v2`): newer client built on
  `github.com/emersion/go-imap/v2`, defining the `imapclient.Client` interface.
  New IMAP client work should target this interface/package.
- **`v2/o365/`**: Office 365 clients implementing `imapclient.Client`:
  - `o365.NewIMAPClient(o365.NewClient(...))`: legacy Outlook REST v2.0 API.
  - `o365.NewGraphMailClient(...)`: Microsoft Graph-backed client wrapping
    `graph.GraphMailClient`.
- **`o365/`**: older copy of the Outlook REST client (v1, not tied to the v2
  interface).
- **`graph/`**: Microsoft Graph mail wrapper (`GraphMailClient`, `Query`,
  well-known folders, SendMail/MIME, rate limiting) around a Kiota-generated
  client.
- **`graph/msgraph/`**: Kiota-generated Graph client (`ApiClient`, `me/`,
  `users/`, `models/`). Huge generated tree; do not edit by hand.
- **`graph/msgraphsdk/`**: hand-written shim mimicking
  `github.com/microsoftgraph/msgraph-sdk-go`'s `GraphServiceClient`, including
  `Me()`. Kept outside `graph/msgraph` because generation uses
  `--clean-output`.
- **`graph/graph-oas-reducer/`**: CLI that reduces Microsoft's full Graph
  OpenAPI spec to the mail/user paths in this repo.
- **`cmd/imapdump/`**: usable example CLI using the v2 client.
- **`cmd/graph-proxy/`**: IMAP+SMTP proxy exposing Microsoft Graph mail as
  standard IMAP/SMTP.
- **`cmd/get-outlook-access-token/`**: helper to obtain an OAuth token.
- **`xoauth2/`**: copied XOAUTH2 SASL implementation (BSD license).

## Commands

```sh
go build ./...
go test ./...                       # includes live/credential-dependent o365 tests (see below)
go test ./graph/... ./cmd/graph-proxy/...   # offline unit + integration tests
 go test -race ./cmd/graph-proxy/...          # race check for proxy integration tests
go vet ./...
```

- There is no Makefile. `.golangci.yml` configures golangci-lint (notably
  disables `errcheck`, `typecheck`, `megacheck`).
- `c` is a local developer helper script (run graph-proxy with secrets from
  `pass`); it is gitignored. `env.sh` contains local OAuth credentials and is
  untracked. Do not commit local certs/keys/trace files.
- Go version is **1.27** (`go.mod`); code uses modern stdlib features such as
  `t.Context()` and `encoding/json/v2` (in `v2/o365`).
- `go.mod` declares `tool` dependencies (`oapi-codegen`,
  `openapi-generator-cli`) used via `go tool`.

### Tests that need live credentials

`o365/o365_test.go` and `v2/o365/o365_test.go` make real API calls and read
`CLIENT_ID`, `CLIENT_SECRET`, `TENANT_ID` from the environment. They are not
skipped when credentials are missing (`NewClient` panics on empty ID/secret),
so prefer targeted offline test packages unless credentials are configured.

### graph-proxy integration tests

`cmd/graph-proxy/integration_test.go` is a hermetic end-to-end suite: real
`imapclient` (go-imap/v2) and `go-smtp` clients talk over TCP to the actual
`imap_proxy`/`smtp_proxy` servers, which talk to a fake HTTPS Microsoft Graph
server (also serving Entra OIDC discovery and the OAuth2 token endpoint).
It covers CAPABILITY/NAMESPACE, LOGIN (including bad credentials), LIST,
STATUS, SELECT, FETCH (BODY[], BODY[1]/1.MIME/1.TEXT,
HEADER.FIELDS, ENVELOPE, BODYSTRUCTURE, RFC822.SIZE, INTERNALDATE, flags,
sequence-number vs UID addressing after EXPUNGE), SEARCH/UID SEARCH,
STORE, UID EXPUNGE, COPY, MOVE fallback, SMTP AUTH/SendMail, and LOGOUT.

- `encodeCriteria` translates only a subset of IMAP SEARCH keys into Graph
  `$filter`/`$search` (flag, date, size, text/body, NOT/OR); `NotFlag` (e.g.
  UNSEEN), `criteria.UID`/`SeqNum` are intersected locally, and other keys
  are ignored rather than failing.
- Run with `GRAPH_PROXY_TEST_LOG=1` to enable debug logs of both the proxy
  and every fake Graph HTTP request/response status; add
  `GRAPH_PROXY_DEBUG_WIRE=1` to dump raw IMAP ingress/egress (including
  credentials).
- The harness sets `AZURE_AUTHORITY_HOST` and `SSL_CERT_FILE` to the TLS test
  server (`trustTestServerCert`) because azidentity requires an `https`
  authority and uses its own HTTP client/transport. Go caches system roots
  once per process, so these tests must not run with `t.Parallel()`.
- Custom endpoints require `graph.CredentialOptions.BaseURL` (wired through
  `config.ProxyConfig.GraphBaseURL` and `-graph-base-url`), which also disables
  MSAL instance discovery when `AZURE_AUTHORITY_HOST` is set.
- The fake expects gzip-compressed request bodies from Kiota
  (`readJSONBody`), and must always include `totalItemCount`/`unreadItemCount`
  on folder objects (`List` and `Status` dereference them unconditionally).

## Code generation (Graph)

`graph/gen.go` contains the `go:generate` pipeline:

1. If `graph/graph-mail.openapi.yaml` is missing, download
   `https://aka.ms/graph/v1.0/openapi.yaml` into `graph/openapi.yaml` and run
   `graph-oas-reducer` with `-include-users-list -drop-discriminators
   -simplify-anyof -keep-schemas microsoft.graph.fileAttachment`.
2. Run Kiota through `go tool openapi-generator-cli`:
   `kiota generate --openapi graph-mail.openapi.yaml --language Go -o msgraph -b
   --clean-output -n github.com/tgulacsi/imapclient/graph/msgraph`
   (`DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1`; Kiota needs libicu on Linux).

The reducer also supports `-follow-discriminator-mappings` (keep the full
polymorphic closure; **cannot** be combined with `-drop-discriminators`),
`-in`, `-out`, `-url`, `-quiet`. See `graph/graph-oas-reducer/README.md` for
details and tradeoffs between Kiota and oapi-codegen.

`graph/msgraph/kiota-lock.json` pins Kiota's client settings (client class
`ApiClient`, backing store enabled, Go namespace
`github.com/tgulacsi/imapclient/graph/msgraph`). `msgraphsdk` relies on the
default class name `ApiClient`; keep it.

## Conventions and patterns

- Handwritten source files carry the SPDX header
  `// SPDX-License-Identifier: AGPL-3.0-or-later` (and copyright line).
  Generated files under `graph/msgraph/` do not. `xoauth2` retains its BSD
  header.
- Logging uses `log/slog` with `github.com/UNO-SOFT/zlog/v2`:
  `zlog.NewLogger(...).SLog()`, `zlog.SFromContext(ctx)`,
  `zlog.NewSContext(ctx, logger)`, and `zlog.VerboseVar` for `-verbose` flags.
- CLI flag/env handling uses `github.com/UNO-SOFT/cli` with `flag.NewFlagSet`
  and `flag.ContinueOnError`; `graph-proxy`'s usage text mentions a
  `GRAPH_PROXY_` env prefix.
- Errors are wrapped with `fmt.Errorf("context: %w", err)`.
- Concurrency uses `golang.org/x/sync/errgroup` and context cancellation;
  shutdown via `signal.NotifyContext`.
- Both v1 and v2 clients export `TLSConfig` with `InsecureSkipVerify: true`.
  `Timeout` is 30s in the root package.
- `imapclient.LogMask`/`LogAll` controls protocol logging; `SetLogger` and
  `SetLogMask` are part of `v2` client interface (o365 stubs return false).

## Gotchas

- **Package naming collision**: both the root and `v2/` import as package
  `imapclient`. Import `.../v2` for the `Client` interface. `v2/o365` imports it
  as `imapclient`.
- **`graph-proxy` IMAP login**: username must be `user<TAB-separator>tenantID`
  where separator is `\n` (literal newline), `%0A`, or `,`; password is the
  Azure client secret. See `cmd/graph-proxy/imap-proxy/session.go` `Login`.
  Client ID defaults to the app registered in the README.
- `graph-proxy` defaults: IMAP `:1143` (positional arg overrides), SMTP `:1025`
  (disable with `-smtp=""`), `-concurrency 8`, `-rate-limit 10` HTTP calls/sec,
  cache dir under user cache `graph-proxy`, 512 MiB `filecache`. It also opens a
  bbolt UID map at `<cache-dir>.db` and supports `-pprof`.
- Graph auth modes in `graph.NewGraphMailClient`: client certificate if
  `CredentialOptions.Key` is set; interactive browser/delegated if `Secret` is
  empty; client-secret application flow otherwise. Delegated scopes differ from
  application `.default`. Token cache uses `azidentity/cache`.
- `GraphMailClient` is returned by value and holds a `*rate.Limiter` (default
  24/s); `SetLimit` mutates the shared limiter.
- `graph/msgraphsdk.Me()` implements `/me` by using `/users/{user-id}` with the
  sentinel id `"me-token-to-replace"` (mirroring the official SDK).
- IMAP `CAPABILITY` in `graph-proxy` advertises `NAMESPACE`, `UIDPLUS`,
  `ESEARCH`, `STATUS=SIZE` only **after** authentication (`imapserver` filters
  pre-auth capabilities); `MOVE` is not advertised, so go-imap/v2 clients use
  the standard COPY + STORE \Deleted + UID EXPUNGE fallback.
- `SELECT`'s `UIDNext` comes from the bbolt `uidMap` high-water mark (`N:`
  bucket) of UIDs assigned so far (starts at 1 before any FETCH/SEARCH), not
  from the Graph message count; `U:` maps active UIDs to Graph message IDs
  (removed on EXPUNGE), `M:` keeps msgID->UID forever so UIDs are not reused.
  Untagged FETCH/STORE/EXPUNGE lines always carry the 1-based **sequence
  number** (not UID); the `UID` data item is emitted only for UID FETCH or
  when explicitly requested. FETCH/STORE responses may arrive out of order
  because `uidMap.forNumSet` runs them in an `errgroup`.
- The Kiota-generated tree is very large and noisy for searches; scope greps to
  `graph/graph.go`, `graph/msgraphsdk`, `v2`, or `cmd`.
- `graph/graph-oas-reducer` tests validate the dangling
  `discriminator.mapping` bug that OpenAPI validators miss; run `go test ./...`
  from that directory.
- The proxy's `message_test.go` reads `.eml`/`.eml.gz` fixtures from
  `cmd/graph-proxy/testdata` (relative `../testdata` from the test package) and
  checks `writeBodySection` byte-for-byte round-trips.
- `gen-selfsigned-cert.sh <domain>` creates `<domain>.{key,csr,crt}` with
  openssl; existing `imap-proxy.*` and `mail-watcher.*` certs are local dev
  artifacts.
- `graph/gen.go` has a commented-out `oapi-codegen`/`go : generate` line; only
  the Kiota line is active.
