package config

import "reflect"

// Clone returns a deep copy of c: every map, slice, pointer and interface-held
// value is duplicated, so the copy shares no mutable memory with the original.
// nil-ness of maps and slices is preserved (a nil `tun_route_address` and an
// explicit `[]` mean different things to the generator).
//
// It is the primitive behind the config-ownership contract (B119): the
// orchestrator runs on published, immutable snapshots; the TUI edits its own
// copy and hands the orchestrator a fresh Clone through CmdReloadProfile;
// wizard-style sub-editors work on a Clone of the TUI copy and are adopted
// only on save, so a cancelled edit leaves nothing behind. A nil receiver
// clones to nil.
//
// Implemented reflectively so a field added to the schema tomorrow is copied
// without anyone remembering to extend a hand-written copier; the cost is a
// few microseconds per call, paid only on config edits.
func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	return deepCopy(reflect.ValueOf(c)).Interface().(*Config)
}

// deepCopy duplicates v. Structs are first copied by value (so unexported
// fields such as the ones inside time.Time survive) and then every exported
// field is deep-copied over the shallow copy.
func deepCopy(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Ptr:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		out := reflect.New(v.Type().Elem())
		out.Elem().Set(deepCopy(v.Elem()))
		return out
	case reflect.Interface:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		out := reflect.New(v.Type()).Elem()
		out.Set(deepCopy(v.Elem()))
		return out
	case reflect.Map:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		for iter := v.MapRange(); iter.Next(); {
			out.SetMapIndex(deepCopy(iter.Key()), deepCopy(iter.Value()))
		}
		return out
	case reflect.Slice:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(deepCopy(v.Index(i)))
		}
		return out
	case reflect.Array:
		out := reflect.New(v.Type()).Elem()
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(deepCopy(v.Index(i)))
		}
		return out
	case reflect.Struct:
		out := reflect.New(v.Type()).Elem()
		out.Set(v)
		for i := 0; i < v.NumField(); i++ {
			f := out.Field(i)
			if !f.CanSet() {
				continue
			}
			f.Set(deepCopy(v.Field(i)))
		}
		return out
	default:
		return v
	}
}
