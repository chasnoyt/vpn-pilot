package keyinput

import "testing"

func TestNormalizeShortcut_RussianLayout(t *testing.T) {
	cases := map[string]string{
		"й":      "q",
		"к":      "r",
		"с":      "c",
		"т":      "n",
		"з":      "p",
		"ц":      "w",
		"р":      "h",
		"о":      "j",
		"л":      "k",
		"д":      "l",
		"х":      "[",
		"ъ":      "]",
		"ctrl+ы": "ctrl+s",
		"ctrl+с": "ctrl+c",
	}
	for in, want := range cases {
		if got := NormalizeShortcut(in); got != want {
			t.Errorf("NormalizeShortcut(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeShortcut_LeavesOtherKeys(t *testing.T) {
	cases := []string{"q", "Q", "enter", "shift+tab", "ctrl+s", "", "hello"}
	for _, in := range cases {
		if got := NormalizeShortcut(in); got != in {
			t.Errorf("NormalizeShortcut(%q) = %q, want unchanged", in, got)
		}
	}
}
