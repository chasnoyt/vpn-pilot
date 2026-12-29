package wizard

import (
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"singbox-watchdog/internal/config"
)

// The writer lists every key by hand, so a new config field is lost on the next save until
// someone adds it here too. Fill the whole struct and look for each key in the output.
func TestRender_WritesEveryConfigKey(t *testing.T) {
	cfg := &config.Config{}
	fillValue(reflect.ValueOf(cfg).Elem())
	// Written only when they differ from the default, and only for a known value.
	cfg.Routing.OnClientDown = config.OnClientDownBlock
	cfg.SingBox.ProfileSwitch = config.ProfileSwitchHot

	body, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatalf("rendered YAML does not parse: %v", err)
	}
	// Deprecated: Load moves it to singbox.tun_interface and clears it.
	known := map[string]bool{"supervisor.tun_adapters": true}
	var lost []string
	missingKeys(reflect.TypeOf(*cfg), doc, "", func(path string) {
		if !known[path] {
			lost = append(lost, path)
		}
	})
	sort.Strings(lost)
	if len(lost) > 0 {
		t.Errorf("saving a config drops these keys:\n  %s", strings.Join(lost, "\n  "))
	}
}

func fillValue(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fillValue(v.Elem())
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				fillValue(v.Field(i))
			}
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fillValue(v.Index(0))
	case reflect.Map:
		key, elem := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fillValue(key)
		fillValue(elem)
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(key, elem)
	case reflect.Interface:
		v.Set(reflect.ValueOf("x"))
	case reflect.String:
		v.SetString("x")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int64:
		v.SetInt(7)
		if v.Type() == reflect.TypeOf(time.Duration(0)) {
			v.SetInt(int64(7 * time.Second))
		}
	case reflect.Float64:
		v.SetFloat(0.5)
	default:
		panic("fillValue: unsupported kind " + v.Kind().String())
	}
}

// missingKeys reports the yaml keys of t that node does not hold. It looks into the first
// element of a list or map, which is all fillValue creates.
func missingKeys(t reflect.Type, node any, path string, report func(string)) {
	switch t.Kind() {
	case reflect.Pointer:
		missingKeys(t.Elem(), node, path, report)
	case reflect.Slice:
		if list, ok := node.([]any); ok && len(list) > 0 {
			missingKeys(t.Elem(), list[0], path, report)
		}
	case reflect.Map:
		if m, ok := node.(map[string]any); ok {
			for _, elem := range m {
				missingKeys(t.Elem(), elem, path, report)
			}
		}
	case reflect.Struct:
		m, ok := node.(map[string]any)
		if !ok {
			return // a scalar form of the struct, such as a duration
		}
		for i := 0; i < t.NumField(); i++ {
			field := t.Field(i)
			key, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
			if !field.IsExported() || key == "-" {
				continue
			}
			if key == "" {
				key = strings.ToLower(field.Name)
			}
			sub := strings.TrimPrefix(path+"."+key, ".")
			value, present := m[key]
			if !present {
				report(sub)
				continue
			}
			missingKeys(field.Type, value, sub, report)
		}
	}
}
