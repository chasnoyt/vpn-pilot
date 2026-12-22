package activator

import (
	"reflect"
	"testing"
)

func TestExpandArgs(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		profile string
		want    []string
	}{
		{
			name: "nil args",
			args: nil, profile: "whatever",
			want: nil,
		},
		{
			name: "empty args slice",
			args: []string{}, profile: "x",
			want: []string{},
		},
		{
			name: "no placeholder",
			args: []string{"--daemon", "--verbose"}, profile: "home",
			want: []string{"--daemon", "--verbose"},
		},
		{
			name: "single placeholder whole arg",
			args: []string{"--config", "{{profile}}"}, profile: "C:/ovpn/home.ovpn",
			want: []string{"--config", "C:/ovpn/home.ovpn"},
		},
		{
			name: "placeholder embedded in arg",
			args: []string{"--config=/etc/{{profile}}.conf"}, profile: "home",
			want: []string{"--config=/etc/home.conf"},
		},
		{
			name: "multiple placeholders in one arg",
			args: []string{"{{profile}}/{{profile}}"}, profile: "p",
			want: []string{"p/p"},
		},
		{
			name: "multiple placeholders across args",
			args: []string{"connect", "{{profile}}", "--also", "{{profile}}"}, profile: "Corp VPN",
			want: []string{"connect", "Corp VPN", "--also", "Corp VPN"},
		},
		{
			name: "empty profile substitutes empty string",
			args: []string{"--config", "{{profile}}"}, profile: "",
			want: []string{"--config", ""},
		},
		{
			name: "profile with special chars preserved",
			args: []string{"{{profile}}"}, profile: `C:\Users\me\profile with spaces.ovpn`,
			want: []string{`C:\Users\me\profile with spaces.ovpn`},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := expandArgs(tc.args, tc.profile)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("expandArgs(%v, %q) = %v, want %v", tc.args, tc.profile, got, tc.want)
			}
		})
	}
}

func TestExpandArgs_DoesNotMutateInput(t *testing.T) {
	in := []string{"--config", "{{profile}}"}
	orig := append([]string(nil), in...)
	_ = expandArgs(in, "home")
	if !reflect.DeepEqual(in, orig) {
		t.Errorf("input mutated: got %v, want %v", in, orig)
	}
}
