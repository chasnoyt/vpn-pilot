package keyinput

import "strings"

var ruQWERTY = map[rune]string{
	'й': "q",
	'ц': "w",
	'у': "e",
	'к': "r",
	'е': "t",
	'н': "y",
	'г': "u",
	'ш': "i",
	'щ': "o",
	'з': "p",
	'х': "[",
	'ъ': "]",
	'ф': "a",
	'ы': "s",
	'в': "d",
	'а': "f",
	'п': "g",
	'р': "h",
	'о': "j",
	'л': "k",
	'д': "l",
	'ж': ";",
	'э': "'",
	'я': "z",
	'ч': "x",
	'с': "c",
	'м': "v",
	'и': "b",
	'т': "n",
	'ь': "m",
	'б': ",",
	'ю': ".",
}

// NormalizeShortcut translates printable keys from the Russian ЙЦУКЕН layout
// to their physical QWERTY shortcut equivalents while leaving named keys and
// text input messages untouched by the caller.
func NormalizeShortcut(s string) string {
	if mapped, ok := normalizeSingleRune(s); ok {
		return mapped
	}
	if prefix, rest, ok := strings.Cut(s, "+"); ok {
		if mapped, mappedOK := normalizeSingleRune(rest); mappedOK {
			return prefix + "+" + mapped
		}
	}
	return s
}

func normalizeSingleRune(s string) (string, bool) {
	runes := []rune(s)
	if len(runes) != 1 {
		return "", false
	}
	mapped, ok := ruQWERTY[runes[0]]
	return mapped, ok
}
