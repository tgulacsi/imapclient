# graph-oas-reducer

Reduces the Microsoft Graph OpenAPI description (`https://aka.ms/graph/v1.0/openapi.yaml`,
~38-45 MB, 10k+ paths) to the mail paths used by this repository, together with the
transitive `$ref` closure of the referenced components.

Kept paths:

- `/me` (GET only) and `/me/sendMail`
- `/me/mailFolders/**` and `/me/messages/**`
- `/users/{user-id}/mailFolders/**`, `/users/{user-id}/messages/**` and
  `/users/{user-id}/sendMail`
- with `-include-users-list`: `GET /users` and `GET /users/{user-id}` (mailbox iteration)

Everything else (`/admin`, `/users/{user-id}/manager`, ...) is dropped.

## Usage

```sh
# From a previously downloaded spec (recommended; deterministic and offline):
go run . -in ../openapi.yaml -out graph-mail.openapi.yaml

# Download the current spec from Microsoft:
go run . -out graph-mail.openapi.yaml

# Also keep the user list endpoints for mailbox candidate iteration:
go run . -in ../openapi.yaml -out graph-mail.openapi.yaml -include-users-list

# Suppress the summary on stderr:
go run . -in ../openapi.yaml -out graph-mail.openapi.yaml -quiet
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-in` | `""` | Input YAML file. When empty, `-url` is downloaded. |
| `-out` | `graph-mail.openapi.yaml` | Output file. |
| `-url` | `https://aka.ms/graph/v1.0/openapi.yaml` | Source URL when `-in` is empty. |
| `-include-users-list` | `false` | Keep `GET /users` and `GET /users/{user-id}`. |
| `-follow-discriminator-mappings` | `false` | Keep every schema referenced from a discriminator mapping (full polymorphic closure; see below). |
| `-drop-discriminators` | `false` | Remove all `discriminator` objects (needed by some code generators; see below). Cannot be combined with `-follow-discriminator-mappings`. |
| `-simplify-anyof` | `false` | Collapse `anyOf: [$ref X, free-form object]` to `$ref X`; avoids union wrapper types in generated Go code. |
| `-keep-schemas` | `""` | Comma-separated extra schema names to keep, e.g. `microsoft.graph.fileAttachment` for `sendMail`. |
| `-quiet` | `false` | Suppress the summary and warnings on stderr. |

## Discriminator mappings

The values of a schema `discriminator.mapping` are plain strings, not
`{$ref: ...}` objects. Left alone, the reducer drops those target schemas while
leaving the mapping strings in place, so the output contains dangling references.

By default the reducer now prunes mapping entries whose target component was
dropped. This keeps the output small (~600 KB, 51 components) and
self-consistent, but it also removes hints for polymorphic subtypes that no
kept path references directly (for example `fileAttachment`/`itemAttachment`).

Pass `-follow-discriminator-mappings` to keep the whole polymorphic closure
instead. Be aware that Graph's `microsoft.graph.entity` schema has a
discriminator mapping with 1140 entries covering the entire model, so this
grows the output to ~5.8 MB and ~3480 components.

## Generating Go code

Two generators were tested against the trimmed file.

### Kiota (recommended for Graph)

Kiota understands Graph's `allOf` hierarchies and does not need any changes to
the spec. The repository already uses the Kiota Go runtime. On Linux, Kiota
needs libicu; `graph/gen.go` wraps the call in `nix-shell -p icu.dev`:

```sh
LD_LIBRARY_PATH=/nix/store/...-icu4c-77.1/lib \
  go tool openapi-generator-cli kiota generate \
    --openapi graph/graph-mail.openapi.yaml \
    --language Go -o msgraph -b --clean-output \
    -n github.com/tgulacsi/imapclient/graph/msgraph
```

Tested result: 880 Go files, 2.7-8.7 MB depending on whether
`-include-users-list` was used; compiles against
`github.com/microsoft/kiota-bundle-go v1.5.0`.

### oapi-codegen

`oapi-codegen` cannot merge two schemas that both declare a discriminator, and
Graph declares one on nearly every base type (`entity`, `outlookItem`,
`message`, ...). It also turns Graph's `anyOf: [$ref, free-form object]` fields
into union wrapper types. The repository therefore generates from a rewritten
spec (`graph/gen.go`):

```sh
# from the graph/ directory
go run ./graph-oas-reducer -in openapi.yaml -out graph-mail.openapi.yaml \
  -include-users-list -drop-discriminators -simplify-anyof \
  -keep-schemas microsoft.graph.fileAttachment

go tool oapi-codegen -generate types,client,skip-prune \
  -o msgraph/msgraph.gen.go -package msgraph graph-mail.openapi.yaml
```

`skip-prune` is needed because `fileAttachment` is only referenced from the
`sendMail` JSON body, not from a `$ref` in the trimmed paths.

Tested with `oapi-codegen` v2.9.0 and `-include-users-list`: ~3400 generated
types, 177 paths. The generated code uses `runtime.JSONMarshal`, so it needs
`github.com/oapi-codegen/runtime` v1.9.1 or newer. Polymorphic `@odata.type`
handling is lost: `discriminator` is removed and `allOf` is flattened.

`graph/graph.go` wraps the generated types with the getter/setter API used by
the rest of the module. Null fields are stripped from request bodies to avoid
PATCHing explicit `null`s for every property the generated structs declare
without `omitempty`.

### Other generators

- `ogen` rejects these schemas (`merge discriminator`, `complex anyOf`,
  `text/plain` responses) and can only skip the affected operations.
- OpenAPI Generator's `go` generator ran out of Java heap while embedding the
  spec and is not recommended for this file.

## Testing

```sh
go test ./...
```

The tests use an inline fixture and cover:

- mail path selection and dropping of unrelated paths
- `/me`, sendMail and the user mail paths
- keeping all operations (not just `GET`) of a kept path item
- the `-include-users-list` behaviour
- transitive `$ref` closure, including `discriminator.mapping` targets
- pruning of unreachable components and mapping entries
- extra schemas kept with `-keep-schemas`
- `anyOf` simplification
- security schemes, tags and metadata
- the "no paths matched" error

`go test ./...` is also the regression test for the dangling-mapping bug:
OpenAPI validators generally do not resolve `discriminator.mapping` values, so
they pass even when those references are broken.

## Verifying a generated file

```sh
npx --yes @redocly/cli lint --skip-rule security-defined graph-mail.openapi.yaml
```

`security-defined` is skipped because the source Graph description itself
declares no security schemes; the remaining `tag-description` warnings are
inherited from the source as well.

Both the pruned and the `-follow-discriminator-mappings` output validate with
kin-openapi and have no dangling `#/components/...` strings.
