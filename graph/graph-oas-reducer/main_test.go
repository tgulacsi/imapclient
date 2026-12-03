package main

import (
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const testSpec = `
openapi: 3.0.4
info:
  title: test
  version: v1.0
servers:
  - url: https://example.test
security:
  - oauth2: []
tags:
  - name: mailFolders.user
  - name: admin.admin
paths:
  /me/mailFolders:
    get:
      tags: [mailFolders.user]
      security:
        - oauth2: [Mail.Read]
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/mailFolder'
    delete:
      responses:
        "204":
          description: no content
  /me/mailFolders/{mailFolder-id}/messages:
    get:
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/message'
  /me/messages:
    get:
      parameters:
        - $ref: '#/components/parameters/count'
      responses:
        "200":
          description: ok
  /me/messages/{message-id}/attachments:
    get:
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/attachment'
  /me/sendMail:
    post:
      responses:
        "202":
          description: accepted
  /users:
    get:
      responses:
        "200":
          description: ok
    post:
      responses:
        "201":
          description: created
  /users/{user-id}:
    get:
      responses:
        "200":
          description: ok
    patch:
      responses:
        "204":
          description: no content
  /users/{user-id}/mailFolders:
    get:
      responses:
        "200":
          description: ok
  /me:
    get:
      responses:
        "200":
          description: ok
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/user'
    patch:
      responses:
        "204":
          description: no content
  /users/{user-id}/sendMail:
    post:
      responses:
        "202":
          description: accepted
  /admin:
    get:
      responses:
        "200":
          description: ok
components:
  parameters:
    count:
      name: $count
      in: query
      schema:
        type: boolean
    top:
      name: $top
      in: query
      schema:
        type: integer
  securitySchemes:
    oauth2:
      type: http
      scheme: bearer
  schemas:
    entity:
      type: object
    user:
      allOf:
        - $ref: '#/components/schemas/entity'
        - type: object
          properties:
            displayName:
              type: string
    mailFolder:
      allOf:
        - $ref: '#/components/schemas/entity'
        - type: object
          properties:
            displayName:
              type: string
    message:
      allOf:
        - $ref: '#/components/schemas/entity'
        - type: object
          properties:
            attachments:
              type: array
              items:
                $ref: '#/components/schemas/attachment'
    attachment:
      type: object
      discriminator:
        propertyName: '@odata.type'
        mapping:
          fileAttachment: '#/components/schemas/fileAttachment'
          itemAttachment: '#/components/schemas/itemAttachment'
      properties:
        contentType:
          type: string
    fileAttachment:
      allOf:
        - $ref: '#/components/schemas/attachment'
        - type: object
          properties:
            contentBytes:
              type: string
              format: byte
    itemAttachment:
      allOf:
        - $ref: '#/components/schemas/attachment'
        - type: object
          properties:
            item:
              $ref: '#/components/schemas/message'
    unusedSchema:
      type: object
`

func mustReduce(t *testing.T, spec string, includeUsersList bool) map[string]any {
	t.Helper()
	out, _ := reduceDoc(t, spec, includeUsersList, false)
	return out
}

func mustReduceFollow(t *testing.T, spec string, includeUsersList bool) (map[string]any, []string) {
	t.Helper()
	return reduceDoc(t, spec, includeUsersList, true)
}

func reduceDoc(t *testing.T, spec string, includeUsersList, followMappings bool) (map[string]any, []string) {
	t.Helper()
	return reduceDocOpts(t, spec, reduceOptions{
		includeUsersList: includeUsersList,
		followMappings:   followMappings,
		pruneMappings:    !followMappings,
	})
}

func reduceDocOpts(t *testing.T, spec string, opts reduceOptions) (map[string]any, []string) {
	t.Helper()

	var raw any
	if err := yaml.Unmarshal([]byte(spec), &raw); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	doc, ok := normalize(raw).(map[string]any)
	if !ok {
		t.Fatal("fixture is not a mapping")
	}

	out, _, warnings, err := reduce(doc, opts)
	if err != nil {
		t.Fatalf("reduce: %v", err)
	}
	return out, warnings
}

func pathNames(out map[string]any) []string {
	paths := asMap(out["paths"])
	names := make([]string, 0, len(paths))
	for name := range paths {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func wantPaths(t *testing.T, out map[string]any, want ...string) {
	t.Helper()
	sort.Strings(want)
	if got := pathNames(out); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("paths:\n got: %v\nwant: %v", got, want)
	}
}

// componentRefs returns every string in v that looks like a local component
// reference, including discriminator mapping values and link operation refs.
func componentRefs(v any) []string {
	var refs []string
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for _, vv := range x {
				walk(vv)
			}
		case []any:
			for _, vv := range x {
				walk(vv)
			}
		case string:
			if strings.HasPrefix(x, "#/components/") {
				refs = append(refs, x)
			}
		}
	}
	walk(v)
	return refs
}

func wantRefsResolve(t *testing.T, out map[string]any) {
	t.Helper()
	components := asMap(out["components"])
	for _, ref := range componentRefs(out) {
		section, name, ok := parseComponentRef(ref)
		if !ok {
			t.Errorf("unparsable component ref %q", ref)
			continue
		}
		if _, found := asMap(components[section])[name]; !found {
			t.Errorf("dangling ref %q", ref)
		}
	}
}

func TestReduceKeepsOnlyMailPaths(t *testing.T) {
	out := mustReduce(t, testSpec, false)

	wantPaths(t, out,
		"/me",
		"/me/mailFolders",
		"/me/mailFolders/{mailFolder-id}/messages",
		"/me/messages",
		"/me/messages/{message-id}/attachments",
		"/me/sendMail",
		"/users/{user-id}/mailFolders",
		"/users/{user-id}/sendMail",
	)

	// All methods of a kept path must survive, not just GET.
	mailFolders := asMap(asMap(out["paths"])["/me/mailFolders"])
	if _, ok := mailFolders["get"]; !ok {
		t.Error("GET /me/mailFolders was dropped")
	}
	if _, ok := mailFolders["delete"]; !ok {
		t.Error("DELETE /me/mailFolders was dropped")
	}
	// /me itself only needs GET.
	me := asMap(asMap(out["paths"])["/me"])
	if _, ok := me["get"]; !ok {
		t.Error("GET /me was dropped")
	}
	if _, ok := me["patch"]; ok {
		t.Error("PATCH /me should not be kept")
	}
}

func TestReduceWithUsersList(t *testing.T) {
	out := mustReduce(t, testSpec, true)

	wantPaths(t, out,
		"/me",
		"/me/mailFolders",
		"/me/mailFolders/{mailFolder-id}/messages",
		"/me/messages",
		"/me/messages/{message-id}/attachments",
		"/me/sendMail",
		"/users",
		"/users/{user-id}",
		"/users/{user-id}/mailFolders",
		"/users/{user-id}/sendMail",
	)

	user := asMap(asMap(out["paths"])["/users/{user-id}"])
	if _, ok := user["get"]; !ok {
		t.Error("GET /users/{user-id} was dropped")
	}
	if _, ok := user["patch"]; ok {
		t.Error("PATCH /users/{user-id} should not be kept")
	}
}

func TestReduceKeepsDiscriminatorMappingTargets(t *testing.T) {
	// By default, mapping entries whose target is dropped are pruned so the
	// output stays small and self-consistent.
	out := mustReduce(t, testSpec, false)

	schemas := asMap(asMap(out["components"])["schemas"])
	for _, name := range []string{"entity", "mailFolder", "message", "attachment"} {
		if _, ok := schemas[name]; !ok {
			t.Errorf("schema %q was dropped", name)
		}
	}
	for _, name := range []string{"fileAttachment", "itemAttachment", "unusedSchema"} {
		if _, ok := schemas[name]; ok {
			t.Errorf("schema %q was kept", name)
		}
	}
	if mapping := asMap(asMap(asMap(schemas["attachment"])["discriminator"])["mapping"]); len(mapping) != 0 {
		t.Errorf("dangling discriminator mapping was not pruned: %v", mapping)
	}
	wantRefsResolve(t, out)

	// With -follow-discriminator-mappings the whole polymorphic closure is
	// kept and no mapping entry is removed.
	followed, warnings := mustReduceFollow(t, testSpec, false)
	for _, w := range warnings {
		if strings.Contains(w, "pruned") {
			t.Errorf("unexpected prune warning in follow mode: %q", w)
		}
	}
	schemas = asMap(asMap(followed["components"])["schemas"])
	for _, name := range []string{"entity", "mailFolder", "message", "attachment", "fileAttachment", "itemAttachment"} {
		if _, ok := schemas[name]; !ok {
			t.Errorf("follow mode dropped schema %q", name)
		}
	}
	if mapping := asMap(asMap(asMap(schemas["attachment"])["discriminator"])["mapping"]); len(mapping) != 2 {
		t.Errorf("attachment mapping = %v, want 2 entries", mapping)
	}
	wantRefsResolve(t, followed)
}

func TestReduceComponentsAndMetadata(t *testing.T) {
	out := mustReduce(t, testSpec, false)

	components := asMap(out["components"])
	params := asMap(components["parameters"])
	if _, ok := params["count"]; !ok {
		t.Error("referenced parameter count was dropped")
	}
	if _, ok := params["top"]; ok {
		t.Error("unreferenced parameter top was kept")
	}

	if _, ok := asMap(components["securitySchemes"])["oauth2"]; !ok {
		t.Error("used security scheme oauth2 was dropped")
	}
	if _, ok := out["security"]; !ok {
		t.Error("root security was dropped")
	}
	if _, ok := out["info"]; !ok {
		t.Error("info was dropped")
	}

	tags := out["tags"].([]any)
	if len(tags) != 1 || asMap(tags[0])["name"] != "mailFolders.user" {
		t.Errorf("tags = %v, want only mailFolders.user", tags)
	}
}

func TestReduceKeepExtraSchemas(t *testing.T) {
	out, warnings := reduceDocOpts(t, testSpec, reduceOptions{
		pruneMappings: true,
		keepSchemas:   []string{"unusedSchema"},
	})
	schemas := asMap(asMap(out["components"])["schemas"])
	if _, ok := schemas["unusedSchema"]; !ok {
		t.Error("kept schema unusedSchema is missing")
	}
	wantRefsResolve(t, out)
	for _, w := range warnings {
		if strings.Contains(w, "unusedSchema") {
			t.Errorf("unexpected warning: %q", w)
		}
	}
}

func TestStripDiscriminators(t *testing.T) {
	out := mustReduce(t, testSpec, false)

	if n := stripDiscriminators(out); n != 1 {
		t.Errorf("stripDiscriminators removed %d objects, want 1", n)
	}
	schemas := asMap(asMap(out["components"])["schemas"])
	if _, ok := asMap(schemas["attachment"])["discriminator"]; ok {
		t.Error("attachment discriminator was not removed")
	}
	wantRefsResolve(t, out)
}

func TestReduceNoMatchingPaths(t *testing.T) {
	spec := `
openapi: 3.0.4
info: {title: test, version: v1.0}
paths:
  /admin:
    get:
      responses:
        "200": {description: ok}
`
	var raw any
	if err := yaml.Unmarshal([]byte(spec), &raw); err != nil {
		t.Fatal(err)
	}
	doc := normalize(raw).(map[string]any)
	if _, _, _, err := reduce(doc, reduceOptions{pruneMappings: true}); err == nil {
		t.Fatal("reduce succeeded, want no-match error")
	}
}

func TestSimplifyAnyOf(t *testing.T) {
	var raw any
	if err := yaml.Unmarshal([]byte(`
recipient:
  properties:
    emailAddress:
      anyOf:
        - $ref: '#/components/schemas/emailAddress'
        - nullable: true
          type: object
genuine:
  anyOf:
    - $ref: '#/components/schemas/a'
    - $ref: '#/components/schemas/b'
`), &raw); err != nil {
		t.Fatal(err)
	}
	doc := normalize(raw)

	if n := simplifyAnyOfNodes(doc); n != 1 {
		t.Fatalf("simplified %d anyOf nodes, want 1", n)
	}
	email := asMap(asMap(asMap(doc)["recipient"])["properties"])["emailAddress"]
	emailMap := asMap(email)
	if got := emailMap["$ref"]; got != "#/components/schemas/emailAddress" {
		t.Errorf("$ref = %v, want '#/components/schemas/emailAddress'", got)
	}
	if _, ok := emailMap["anyOf"]; ok {
		t.Error("anyOf was not removed")
	}
	if _, ok := asMap(asMap(doc)["genuine"])["anyOf"]; !ok {
		t.Error("genuine two-ref anyOf must be kept")
	}
}

func TestIsMailPath(t *testing.T) {
	tests := map[string]bool{
		"/me/mailFolders": true,
		"/me/mailFolders/{mailFolder-id}/childFolders":                      true,
		"/me/mailFolders/{mailFolder-id}/messages/{message-id}/attachments": true,
		"/me/messages":                           true,
		"/me/messages/{message-id}":              true,
		"/me/sendMail":                           true,
		"/users/{user-id}/mailFolders":           true,
		"/users/{user-id}/messages/{message-id}": true,
		"/users/{user-id}/sendMail":              true,
		"/me/mailFoldersExtra":                   false,
		"/me/sendMailExtra":                      false,
		"/users":                                 false,
		"/users/{user-id}":                       false,
		"/admin":                                 false,
	}
	for path, want := range tests {
		if got := isMailPath(path); got != want {
			t.Errorf("isMailPath(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestIsUsersListPath(t *testing.T) {
	tests := map[string]bool{
		"/users":                       true,
		"/users/{user-id}":             true,
		"/users/{user-id}/mailFolders": false,
		"/users/{user-id}/messages":    false,
		"/users/{user-id}/manager":     false,
	}
	for path, want := range tests {
		if got := isUsersListPath(path); got != want {
			t.Errorf("isUsersListPath(%q) = %v, want %v", path, got, want)
		}
	}
}
