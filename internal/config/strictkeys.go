package config

import (
	"fmt"
	"reflect"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Strict unknown-key validation (B121). yaml.v3's Decode silently drops keys
// the target struct does not declare, so a typo in a policy knob
// (`tun_strict_rout: false`) used to decode cleanly and quietly run on the
// default — the operator believes the knob is applied, the runtime disagrees,
// and nothing anywhere says so. Every unknown key is therefore a load-time
// ConfigError naming the full YAML path and line.
//
// Deliberately free-form (the walker stops and accepts anything):
//   - `any`-typed values — override payloads (extra_inbounds/outbounds/
//     route_rules/dns_rules, patches[].value) are sing-box JSON fragments with
//     their own schema, validated by `sing-box check`, not by us;
//   - map keys — clients.<name>, profiles.<name>, access_groups.<name> are
//     user-chosen namespaces (values are still checked);
//   - types with a custom UnmarshalYAML we have no schema table for.

// yamlSchemaOverride maps a decoded type to the struct that carries its real
// YAML shape. ClientSpec has a custom UnmarshalYAML that decodes through
// clientSpecYAML (deprecated aliases live only there), so key checking must
// follow the same shape or reject `mode:` that the decoder accepts.
var yamlSchemaOverride = map[reflect.Type]reflect.Type{
	reflect.TypeOf(ClientSpec{}): reflect.TypeOf(clientSpecYAML{}),
}

var yamlUnmarshalerType = reflect.TypeOf((*yaml.Unmarshaler)(nil)).Elem()

// checkUnknownKeys validates the document's keys against Config's schema and
// returns one error naming every unknown key, or nil.
func checkUnknownKeys(root *yaml.Node) error {
	doc := root
	if doc != nil && doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		doc = doc.Content[0]
	}
	if doc == nil {
		return nil
	}
	var unknown []string
	walkUnknownKeys(doc, reflect.TypeOf(Config{}), "", &unknown)
	if len(unknown) == 0 {
		return nil
	}
	return fmt.Errorf("unknown config key(s) — fix the spelling or remove them (a typo here would silently run on the default):\n  %s",
		strings.Join(unknown, "\n  "))
}

func walkUnknownKeys(node *yaml.Node, t reflect.Type, path string, out *[]string) {
	node = resolveAlias(node)
	if node == nil || t == nil {
		return
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if override, ok := yamlSchemaOverride[t]; ok {
		t = override
	}
	switch t.Kind() {
	case reflect.Struct:
		// A custom unmarshaler we have no schema override for can accept keys
		// this walker cannot predict — accept everything rather than reject
		// something the decoder understands.
		if _, overridden := yamlSchemaOverride[t]; !overridden && reflect.PointerTo(t).Implements(yamlUnmarshalerType) {
			return
		}
		if node.Kind != yaml.MappingNode {
			return
		}
		allowed := allowedStructKeys(t)
		for i := 0; i+1 < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			if key.Kind != yaml.ScalarNode {
				continue
			}
			if key.Value == "<<" { // merge key: the merged mapping shares this schema
				walkUnknownKeys(value, t, path, out)
				continue
			}
			fieldType, ok := allowed[key.Value]
			if !ok {
				*out = append(*out, unknownKeyLine(path, key, allowed))
				continue
			}
			walkUnknownKeys(value, fieldType, joinPath(path, key.Value), out)
		}
	case reflect.Map:
		if node.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			name := "?"
			if key.Kind == yaml.ScalarNode {
				name = key.Value
			}
			walkUnknownKeys(value, t.Elem(), joinPath(path, name), out)
		}
	case reflect.Slice, reflect.Array:
		if node.Kind != yaml.SequenceNode {
			return
		}
		for i, item := range node.Content {
			walkUnknownKeys(item, t.Elem(), fmt.Sprintf("%s[%d]", path, i), out)
		}
	default:
		// Scalars and interface{} — nothing to check below here.
	}
}

// allowedStructKeys maps every YAML key the struct decodes to its field type.
func allowedStructKeys(t reflect.Type) map[string]reflect.Type {
	out := make(map[string]reflect.Type, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.PkgPath != "" { // unexported
			continue
		}
		name := f.Tag.Get("yaml")
		if comma := strings.IndexByte(name, ','); comma >= 0 {
			name = name[:comma]
		}
		switch name {
		case "-":
			continue
		case "":
			name = strings.ToLower(f.Name) // yaml.v3 default
		}
		out[name] = f.Type
	}
	return out
}

func unknownKeyLine(path string, key *yaml.Node, allowed map[string]reflect.Type) string {
	line := fmt.Sprintf("%s (line %d)", joinPath(path, key.Value), key.Line)
	if hint := nearestKey(key.Value, allowed); hint != "" {
		return fmt.Sprintf("%s — did you mean %q?", line, hint)
	}
	return line
}

// nearestKey suggests the closest allowed key when the typo is small enough
// (edit distance ≤ 2) that the suggestion is more likely right than noise.
func nearestKey(got string, allowed map[string]reflect.Type) string {
	keys := make([]string, 0, len(allowed))
	for k := range allowed {
		keys = append(keys, k)
	}
	sort.Strings(keys) // deterministic pick among ties
	best, bestDist := "", 3
	for _, k := range keys {
		if d := editDistance(got, k); d < bestDist {
			best, bestDist = k, d
		}
	}
	return best
}

func editDistance(a, b string) int {
	if len(a) > len(b) {
		a, b = b, a
	}
	prev := make([]int, len(a)+1)
	cur := make([]int, len(a)+1)
	for i := range prev {
		prev[i] = i
	}
	for j := 1; j <= len(b); j++ {
		cur[0] = j
		for i := 1; i <= len(a); i++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[i] = min3(prev[i]+1, cur[i-1]+1, prev[i-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(a)]
}

func min3(a, b, c int) int {
	if b < a {
		a = b
	}
	if c < a {
		a = c
	}
	return a
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func resolveAlias(node *yaml.Node) *yaml.Node {
	for node != nil && node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	return node
}
