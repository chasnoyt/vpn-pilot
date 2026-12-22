package activator

import "strings"

// profilePlaceholder is the literal token replaced by ClientSpec.Profile in
// every element of an argv. Kept as a package-level const so the set of
// supported tokens is discoverable in one place — if more tokens are added
// later (e.g. "{{adapter}}"), do it here, not scattered across activators.
const profilePlaceholder = "{{profile}}"

// expandArgs returns a copy of args with every occurrence of "{{profile}}"
// replaced by profile. Empty profile is a legitimate case (not every client
// parameterizes on a profile string), in which case the placeholder is
// replaced with "" — the caller's command line decides whether that's valid.
//
// The input slice is never mutated. A nil input returns nil.
func expandArgs(args []string, profile string) []string {
	if args == nil {
		return nil
	}
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = strings.ReplaceAll(a, profilePlaceholder, profile)
	}
	return out
}
