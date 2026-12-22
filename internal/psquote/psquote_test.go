package psquote

import "testing"

func TestEscape(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: ""},
		{name: "no quotes", in: "Ethernet 2", want: "Ethernet 2"},
		{name: "single quote", in: "Bob's TUN", want: "Bob''s TUN"},
		{name: "two quotes adjacent", in: "a''b", want: "a''''b"},
		{name: "leading quote", in: "'abc", want: "''abc"},
		{name: "trailing quote", in: "abc'", want: "abc''"},
		{name: "only quotes", in: "'''", want: "''''''"},
		{name: "path with apostrophe", in: `C:\Users\O'Brien\file.txt`, want: `C:\Users\O''Brien\file.txt`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Escape(tt.in); got != tt.want {
				t.Fatalf("Escape(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
