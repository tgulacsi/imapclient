package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const defaultURL = "https://aka.ms/graph/v1.0/openapi.yaml"

var httpMethods = map[string]bool{
	"get":     true,
	"put":     true,
	"post":    true,
	"delete":  true,
	"options": true,
	"head":    true,
	"patch":   true,
	"trace":   true,
}

type stats struct {
	pathsIn       int
	pathsOut      int
	opsOut        int
	componentsIn  int
	componentsOut int
}

type reduceOptions struct {
	includeUsersList bool
	followMappings   bool
	pruneMappings    bool
	keepSchemas      []string
}

type reducer struct {
	doc            map[string]any
	components     map[string]any
	keep           map[string]map[string]bool
	usedSecurity   map[string]bool
	followMappings bool
	pruneMappings  bool
	warnings       []string
}

func main() {
	var inPath string
	var outPath string
	var srcURL string
	var includeUsersList bool
	var followMappings bool
	var dropDiscriminators bool
	var simplifyAnyOf bool
	var keepSchemas string
	var quiet bool

	flag.StringVar(&inPath, "in", "", "input OpenAPI YAML file; when empty, -url is downloaded")
	flag.StringVar(&outPath, "out", "graph-mail.openapi.yaml", "output slim OpenAPI YAML file")
	flag.StringVar(&srcURL, "url", defaultURL, "source OpenAPI YAML URL used when -in is empty")
	flag.BoolVar(&includeUsersList, "include-users-list", false, "also keep GET /users and GET /users/{user-id} for mailbox candidate iteration")
	flag.BoolVar(&followMappings, "follow-discriminator-mappings", false, "keep every schema referenced by a discriminator mapping; much larger output, but complete polymorphic closures")
	flag.BoolVar(&dropDiscriminators, "drop-discriminators", false, "remove all discriminator objects; needed by generators that cannot merge allOf chains with discriminators (e.g. oapi-codegen)")
	flag.BoolVar(&simplifyAnyOf, "simplify-anyof", false, "collapse anyOf: [$ref X, free-form object] to X; avoids union wrapper types in generated code")
	flag.StringVar(&keepSchemas, "keep-schemas", "", "comma-separated extra schema names to keep (e.g. microsoft.graph.fileAttachment)")
	flag.BoolVar(&quiet, "quiet", false, "suppress summary on stderr")
	flag.Parse()

	if followMappings && dropDiscriminators {
		fatal(errors.New("-follow-discriminator-mappings and -drop-discriminators are mutually exclusive"))
	}

	b, err := readInput(inPath, srcURL)
	if err != nil {
		fatal(err)
	}

	var raw any
	if err := yaml.Unmarshal(b, &raw); err != nil {
		fatal(fmt.Errorf("parse YAML: %w", err))
	}

	doc, ok := normalize(raw).(map[string]any)
	if !ok {
		fatal(errors.New("expected top-level YAML mapping"))
	}

	out, s, warnings, err := reduce(doc, reduceOptions{
		includeUsersList: includeUsersList,
		followMappings:   followMappings,
		pruneMappings:    !followMappings && !dropDiscriminators,
		keepSchemas:      strings.Split(keepSchemas, ","),
	})
	if err != nil {
		fatal(err)
	}

	droppedDiscriminators := 0
	if dropDiscriminators {
		droppedDiscriminators = stripDiscriminators(out)
	}
	simplifiedAnyOf := 0
	if simplifyAnyOf {
		simplifiedAnyOf = simplifyAnyOfNodes(out)
	}

	outBytes, err := yaml.Marshal(out)
	if err != nil {
		fatal(fmt.Errorf("marshal reduced YAML: %w", err))
	}

	if err := os.WriteFile(outPath, outBytes, 0o644); err != nil {
		fatal(fmt.Errorf("write %s: %w", outPath, err))
	}

	if !quiet {
		fmt.Fprintf(os.Stderr, "wrote %s\n", outPath)
		fmt.Fprintf(os.Stderr, "paths: %d -> %d; operations kept: %d; components: %d -> %d\n", s.pathsIn, s.pathsOut, s.opsOut, s.componentsIn, s.componentsOut)
		if droppedDiscriminators > 0 {
			fmt.Fprintf(os.Stderr, "dropped %d discriminator objects\n", droppedDiscriminators)
		}
		if simplifiedAnyOf > 0 {
			fmt.Fprintf(os.Stderr, "simplified %d anyOf nodes\n", simplifiedAnyOf)
		}
		for _, w := range warnings {
			fmt.Fprintf(os.Stderr, "warning: %s\n", w)
		}
	}
}

func readInput(inPath, srcURL string) ([]byte, error) {
	if inPath != "" {
		return os.ReadFile(inPath)
	}

	client := &http.Client{Timeout: 2 * time.Minute}
	resp, err := client.Get(srcURL)
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", srcURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("download %s: HTTP %s", srcURL, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

func reduce(doc map[string]any, opts reduceOptions) (map[string]any, stats, []string, error) {
	paths := asMap(doc["paths"])
	if paths == nil {
		return nil, stats{}, nil, errors.New("input has no paths object")
	}

	components := asMap(doc["components"])
	if components == nil {
		components = map[string]any{}
	}

	r := &reducer{
		doc:            doc,
		components:     components,
		keep:           map[string]map[string]bool{},
		usedSecurity:   map[string]bool{},
		followMappings: opts.followMappings,
		pruneMappings:  opts.pruneMappings,
	}

	outPaths := map[string]any{}
	usedTags := map[string]bool{}
	var opCount int

	keys := sortedKeys(paths)
	for _, p := range keys {
		pathItem := asMap(paths[p])
		if pathItem == nil {
			continue
		}

		filtered, keptOps := filterPathItem(p, pathItem, opts.includeUsersList)
		if keptOps == 0 {
			continue
		}

		outPaths[p] = filtered
		opCount += keptOps
		collectTags(filtered, usedTags)
		r.walk(filtered)
	}

	if len(outPaths) == 0 {
		return nil, stats{}, nil, errors.New("path filter matched no paths; check the source spec path templates")
	}

	for _, name := range opts.keepSchemas {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		r.addRef("#/components/schemas/" + strings.TrimPrefix(name, "#/components/schemas/"))
	}

	// Root security applies to operations without an operation-level security field.
	if sec, ok := doc["security"]; ok {
		r.collectSecurity(sec)
	}

	out := map[string]any{}
	for _, k := range []string{"openapi", "swagger", "info", "jsonSchemaDialect", "servers", "security", "externalDocs"} {
		if v, ok := doc[k]; ok {
			out[k] = v
		}
	}
	for k, v := range doc {
		if strings.HasPrefix(k, "x-") {
			out[k] = v
		}
	}

	if tags := filterTopLevelTags(doc["tags"], usedTags); len(tags) > 0 {
		out["tags"] = tags
	}

	out["paths"] = outPaths
	outComponents := r.buildComponents()
	if len(outComponents) > 0 {
		out["components"] = outComponents
	}

	s := stats{
		pathsIn:       len(paths),
		pathsOut:      len(outPaths),
		opsOut:        opCount,
		componentsIn:  countComponents(components),
		componentsOut: countComponents(outComponents),
	}
	return out, s, r.warnings, nil
}

func filterPathItem(path string, item map[string]any, includeUsersList bool) (map[string]any, int) {
	mail := isMailPath(path)
	usersList := includeUsersList && isUsersListPath(path)
	meRoot := path == "/me"
	if !mail && !usersList && !meRoot {
		return nil, 0
	}

	out := map[string]any{}
	keptOps := 0
	for _, k := range sortedKeys(item) {
		v := item[k]
		lk := strings.ToLower(k)
		if httpMethods[lk] {
			if mail || (usersList && lk == "get") || (meRoot && lk == "get") {
				out[k] = v
				keptOps++
			}
			continue
		}

		// Preserve Path Item metadata and shared path-level parameters.
		out[k] = v
	}

	if keptOps == 0 {
		return nil, 0
	}
	return out, keptOps
}

func isMailPath(path string) bool {
	if hasPathPrefix(path, "/me/mailFolders") || hasPathPrefix(path, "/me/messages") || path == "/me/sendMail" {
		return true
	}

	parts := splitPath(path)
	if len(parts) >= 3 && parts[0] == "users" && isTemplate(parts[1]) {
		switch parts[2] {
		case "mailFolders", "messages", "sendMail":
			return true
		}
	}
	return false
}

func isUsersListPath(path string) bool {
	if path == "/users" {
		return true
	}
	parts := splitPath(path)
	return len(parts) == 2 && parts[0] == "users" && isTemplate(parts[1])
}

func hasPathPrefix(path, base string) bool {
	return path == base || strings.HasPrefix(path, base+"/")
}

func splitPath(path string) []string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func isTemplate(s string) bool {
	return strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}")
}

func (r *reducer) walk(v any) {
	switch x := v.(type) {
	case map[string]any:
		for _, key := range []string{"$ref", "$dynamicRef"} {
			if ref, ok := x[key].(string); ok {
				r.addRef(ref)
			}
		}
		// Values of a discriminator mapping are plain strings, not
		// {$ref: ...} objects, so they need to be followed explicitly.
		if r.followMappings {
			for _, ref := range discriminatorMapping(x) {
				r.addRef(ref)
			}
		}
		if sec, ok := x["security"]; ok {
			r.collectSecurity(sec)
		}
		for _, vv := range x {
			r.walk(vv)
		}
	case []any:
		for _, vv := range x {
			r.walk(vv)
		}
	}
}

// discriminatorMapping returns the $refs referenced by a schema discriminator's
// mapping, in a deterministic order.
func discriminatorMapping(v map[string]any) []string {
	mapping := asMap(asMap(v["discriminator"])["mapping"])
	if mapping == nil {
		return nil
	}
	refs := make([]string, 0, len(mapping))
	for _, name := range sortedKeys(mapping) {
		if ref, ok := mapping[name].(string); ok {
			refs = append(refs, ref)
		}
	}
	return refs
}

func (r *reducer) addRef(ref string) {
	section, name, ok := parseComponentRef(ref)
	if !ok {
		return
	}
	if r.keep[section] == nil {
		r.keep[section] = map[string]bool{}
	}
	if r.keep[section][name] {
		return
	}

	r.keep[section][name] = true
	sectionMap := asMap(r.components[section])
	if sectionMap == nil {
		r.warnings = append(r.warnings, fmt.Sprintf("missing components.%s for ref %s", section, ref))
		return
	}
	item, ok := sectionMap[name]
	if !ok {
		r.warnings = append(r.warnings, fmt.Sprintf("missing components.%s[%q] for ref %s", section, name, ref))
		return
	}
	r.walk(item)
}

func parseComponentRef(ref string) (section, name string, ok bool) {
	const prefix = "#/components/"
	if !strings.HasPrefix(ref, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(ref, prefix)
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	// Keep the owning component even if a ref points at a nested JSON pointer.
	return decodeJSONPointerToken(parts[0]), decodeJSONPointerToken(parts[1]), true
}

func decodeJSONPointerToken(s string) string {
	// JSON Pointer escape order matters: ~1 first, then ~0.
	return strings.ReplaceAll(strings.ReplaceAll(s, "~1", "/"), "~0", "~")
}

func (r *reducer) collectSecurity(v any) {
	arr, ok := v.([]any)
	if !ok {
		return
	}
	for _, req := range arr {
		m := asMap(req)
		for name := range m {
			r.usedSecurity[name] = true
		}
	}
}

func (r *reducer) buildComponents() map[string]any {
	out := map[string]any{}
	var prunedMappings int

	// Retained is keep restricted to components that actually exist in the
	// source; discriminator mappings are pruned against it.
	retained := map[string]map[string]bool{}
	for section, names := range r.keep {
		origSection := asMap(r.components[section])
		for name := range names {
			if _, ok := origSection[name]; ok {
				if retained[section] == nil {
					retained[section] = map[string]bool{}
				}
				retained[section][name] = true
			}
		}
	}

	sections := sortedKeysBoolMap(r.keep)
	for _, section := range sections {
		origSection := asMap(r.components[section])
		if origSection == nil {
			continue
		}
		sectionOut := map[string]any{}
		names := sortedSet(r.keep[section])
		for _, name := range names {
			item, ok := origSection[name]
			if !ok {
				continue
			}
			if r.pruneMappings {
				var pruned int
				item, pruned = pruneDiscriminatorMappings(item, retained)
				prunedMappings += pruned
			}
			sectionOut[name] = item
		}
		if len(sectionOut) > 0 {
			out[section] = sectionOut
		}
	}

	if prunedMappings > 0 {
		r.warnings = append(r.warnings, fmt.Sprintf("pruned %d discriminator mapping entries pointing to dropped components; use -follow-discriminator-mappings to keep them", prunedMappings))
	}

	if len(r.usedSecurity) > 0 {
		origSchemes := asMap(r.components["securitySchemes"])
		if origSchemes == nil {
			r.warnings = append(r.warnings, "security is used but components.securitySchemes is missing")
			return out
		}

		securityOut := asMap(out["securitySchemes"])
		if securityOut == nil {
			securityOut = map[string]any{}
		}
		for _, name := range sortedSet(r.usedSecurity) {
			if scheme, ok := origSchemes[name]; ok {
				securityOut[name] = scheme
			} else {
				r.warnings = append(r.warnings, fmt.Sprintf("security scheme %q is used but missing from components.securitySchemes", name))
			}
		}
		if len(securityOut) > 0 {
			out["securitySchemes"] = securityOut
		}
	}

	return out
}

// pruneDiscriminatorMappings removes discriminator mapping entries that point
// at components which are not part of the reduced document, returning the
// possibly rewritten value and the number of removed entries.
func pruneDiscriminatorMappings(v any, retained map[string]map[string]bool) (any, int) {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		var pruned int
		for k, vv := range x {
			if k == "discriminator" {
				if d, ok := vv.(map[string]any); ok {
					d2, n := pruneMapping(d, retained)
					out[k] = d2
					pruned += n
					continue
				}
			}
			nv, n := pruneDiscriminatorMappings(vv, retained)
			out[k] = nv
			pruned += n
		}
		return out, pruned
	case []any:
		out := make([]any, len(x))
		var pruned int
		for i, vv := range x {
			nv, n := pruneDiscriminatorMappings(vv, retained)
			out[i] = nv
			pruned += n
		}
		return out, pruned
	default:
		return v, 0
	}
}

func pruneMapping(discriminator map[string]any, retained map[string]map[string]bool) (map[string]any, int) {
	out := make(map[string]any, len(discriminator))
	pruned := 0
	for k, vv := range discriminator {
		if k != "mapping" {
			out[k] = vv
			continue
		}
		mapping, ok := vv.(map[string]any)
		if !ok {
			out[k] = vv
			continue
		}
		filtered := make(map[string]any, len(mapping))
		for name, target := range mapping {
			if ref, ok := target.(string); ok && !isRetainedRef(ref, retained) {
				pruned++
				continue
			}
			filtered[name] = target
		}
		if len(filtered) > 0 {
			out[k] = filtered
		}
	}
	return out, pruned
}

func isRetainedRef(ref string, retained map[string]map[string]bool) bool {
	section, name, ok := parseComponentRef(ref)
	if !ok {
		// External or non-component target: leave it alone.
		return true
	}
	return retained[section][name]
}

// simplifyAnyOfNodes collapses anyOf constructs of the form
// anyOf: [{ $ref: X }, { type: object ... }] to just { $ref: X }.
// Graph uses the free-form-object alternative for forward compatibility, but
// code generators turn such fields into union wrapper types that are painful to
// use from Go.
func simplifyAnyOfNodes(v any) int {
	switch x := v.(type) {
	case map[string]any:
		var simplified int
		for _, vv := range x {
			simplified += simplifyAnyOfNodes(vv)
		}
		anyOf, ok := x["anyOf"].([]any)
		if !ok {
			return simplified
		}
		var refs []map[string]any
		for _, branch := range anyOf {
			m := asMap(branch)
			if m == nil {
				return simplified
			}
			if _, isRef := m["$ref"]; isRef {
				refs = append(refs, m)
				continue
			}
			if isFreeFormObject(m) {
				continue
			}
			return simplified
		}
		if len(refs) != 1 {
			return simplified
		}
		delete(x, "anyOf")
		for k, vv := range refs[0] {
			if _, exists := x[k]; !exists {
				x[k] = vv
			}
		}
		return simplified + 1
	case []any:
		var simplified int
		for _, vv := range x {
			simplified += simplifyAnyOfNodes(vv)
		}
		return simplified
	default:
		return 0
	}
}

func isFreeFormObject(m map[string]any) bool {
	for _, key := range []string{"$ref", "properties", "required", "enum", "allOf", "anyOf", "oneOf", "items"} {
		if _, ok := m[key]; ok {
			return false
		}
	}
	t, hasType := m["type"]
	if !hasType {
		return len(m) == 0 || (len(m) == 1 && m["nullable"] != nil)
	}
	return t == "object"
}

// stripDiscriminators removes every discriminator object and returns how many
// were dropped. Graph declares a discriminator on virtually every base type in
// an allOf chain, which generators such as oapi-codegen cannot merge.
func stripDiscriminators(v any) int {
	switch x := v.(type) {
	case map[string]any:
		var dropped int
		for k, vv := range x {
			if k == "discriminator" {
				delete(x, k)
				dropped++
				continue
			}
			dropped += stripDiscriminators(vv)
		}
		return dropped
	case []any:
		var dropped int
		for _, vv := range x {
			dropped += stripDiscriminators(vv)
		}
		return dropped
	default:
		return 0
	}
}

func collectTags(v any, used map[string]bool) {
	switch x := v.(type) {
	case map[string]any:
		if tags, ok := x["tags"].([]any); ok {
			for _, t := range tags {
				if s, ok := t.(string); ok {
					used[s] = true
				}
			}
		}
		for _, vv := range x {
			collectTags(vv, used)
		}
	case []any:
		for _, vv := range x {
			collectTags(vv, used)
		}
	}
}

func filterTopLevelTags(v any, used map[string]bool) []any {
	tags, ok := v.([]any)
	if !ok || len(used) == 0 {
		return nil
	}
	out := make([]any, 0, len(tags))
	for _, t := range tags {
		m := asMap(t)
		name, _ := m["name"].(string)
		if name != "" && used[name] {
			out = append(out, t)
		}
	}
	return out
}

func countComponents(components map[string]any) int {
	var n int
	for _, section := range components {
		if m := asMap(section); m != nil {
			n += len(m)
		}
	}
	return n
}

func normalize(v any) any {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, v := range x {
			m[k] = normalize(v)
		}
		return m
	case map[any]any:
		m := make(map[string]any, len(x))
		for k, v := range x {
			m[fmt.Sprint(k)] = normalize(v)
		}
		return m
	case []any:
		for i := range x {
			x[i] = normalize(x[i])
		}
		return x
	default:
		return x
	}
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedSet(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedKeysBoolMap(m map[string]map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
