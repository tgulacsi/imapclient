# graph-oas-reducer

Reduces the Microsoft Graph OpenAPI description (`https://aka.ms/graph/v1.0/openapi.yaml`,
~38-45 MB, 10k+ paths) to the mail paths used by this repository, together with the
transitive `$ref` closure of the referenced components.

Kept paths:

- `/me/mailFolders/**` and `/me/messages/**`
- `/users/{user-id}/mailFolders/**` and `/users/{user-id}/messages/**`
- with `-include-users-list`: `GET /users` and `GET /users/{user-id}` (mailbox iteration)

Everything else (`/admin`, `/me/sendMail`, `/users/{user-id}/manager`, ...) is dropped.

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

## Testing

```sh
go test ./...
```

The tests use an inline fixture and cover:

- mail path selection and dropping of unrelated paths
- keeping all operations (not just `GET`) of a kept path item
- the `-include-users-list` behaviour
- transitive `$ref` closure, including `discriminator.mapping` targets
- pruning of unreachable components and mapping entries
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
