package ciscologin

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 default algorithm
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"net/url"
	"strings"
)

// DecodeTOTPSecret accepts a base32 secret or an otpauth:// URI and returns the
// key. Like the authenticator apps it ignores spaces, dashes, padding and case.
func DecodeTOTPSecret(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(s), "otpauth://") {
		u, err := url.Parse(s)
		if err != nil {
			return nil, fmt.Errorf("otpauth uri: %w", err)
		}
		s = u.Query().Get("secret")
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	var (
		acc  uint32
		bits int
		key  []byte
	)
	for _, r := range strings.ToUpper(s) {
		i := strings.IndexRune(alphabet, r)
		if i < 0 {
			continue
		}
		acc = acc<<5 | uint32(i)
		bits += 5
		if bits >= 8 {
			bits -= 8
			key = append(key, byte(acc>>uint(bits)))
			acc &= 1<<uint(bits) - 1
		}
	}
	if len(key) == 0 {
		return nil, errors.New("TOTP secret is empty after cleaning")
	}
	return key, nil
}

// TOTPCode is RFC 6238 for one moment.
func TOTPCode(key []byte, unix int64, digits, period int, algorithm string) string {
	var h func() hash.Hash
	switch strings.ToUpper(strings.ReplaceAll(algorithm, "-", "")) {
	case "SHA256":
		h = sha256.New
	case "SHA512":
		h = sha512.New
	default:
		h = sha1.New
	}
	if digits < 6 || digits > 9 {
		digits = 6
	}
	if period <= 0 {
		period = 30
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(unix/int64(period)))
	mac := hmac.New(h, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[off])&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, bin%mod)
}

// Password alphabets: no look-alikes (l/I/O/0/1), and only symbols that survive
// a line-oriented stdin, a web form and a shell prompt unquoted.
const (
	pwLower   = "abcdefghijkmnopqrstuvwxyz"
	pwUpper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	pwDigits  = "23456789"
	pwSymbols = "!#%*+-=?@_"
)

const (
	minPasswordLength     = 12
	defaultPasswordLength = 20
	maxPasswordLength     = 64
)

func randIndex(n int) (int, error) {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}

// GeneratePassword returns a random password that meets the usual directory
// complexity rule (all four character classes) and contains none of avoid
// (the account name) as a substring. It starts with a letter.
func GeneratePassword(length int, avoid ...string) (string, error) {
	if length < minPasswordLength {
		length = minPasswordLength
	}
	if length > maxPasswordLength {
		length = maxPasswordLength
	}
	all := pwLower + pwUpper + pwDigits + pwSymbols
	for try := 0; try < 50; try++ {
		b := make([]byte, 0, length)
		for _, class := range []string{pwLower, pwUpper, pwDigits, pwSymbols} {
			i, err := randIndex(len(class))
			if err != nil {
				return "", err
			}
			b = append(b, class[i])
		}
		for len(b) < length {
			i, err := randIndex(len(all))
			if err != nil {
				return "", err
			}
			b = append(b, all[i])
		}
		for i := len(b) - 1; i > 0; i-- {
			j, err := randIndex(i + 1)
			if err != nil {
				return "", err
			}
			b[i], b[j] = b[j], b[i]
		}
		letters := pwLower + pwUpper
		if !strings.ContainsRune(letters, rune(b[0])) {
			for i := 1; i < len(b); i++ {
				if strings.ContainsRune(letters, rune(b[i])) {
					b[0], b[i] = b[i], b[0]
					break
				}
			}
		}
		p := string(b)
		if !containsAny(p, avoid) {
			return p, nil
		}
	}
	return "", errors.New("could not generate a password that avoids the account name")
}

// containsAny reports whether p holds an account-name token (3+ characters,
// case-insensitive) — the directory rule rejects those.
func containsAny(p string, avoid []string) bool {
	lp := strings.ToLower(p)
	for _, a := range avoid {
		if i := strings.LastIndex(a, `\`); i >= 0 { // DOMAIN\user
			a = a[i+1:]
		}
		for _, tok := range strings.FieldsFunc(strings.ToLower(a), func(r rune) bool {
			return r == '.' || r == '-' || r == '_' || r == ' ' || r == '@'
		}) {
			if len(tok) >= 3 && strings.Contains(lp, tok) {
				return true
			}
		}
	}
	return false
}

// validTypedPassword checks a password a person typed for storing: printable
// ASCII without spaces, so that it reaches vpncli's stdin byte for byte.
func validTypedPassword(p string) error {
	if len(p) < 6 {
		return errors.New("shorter than 6 characters")
	}
	for _, r := range p {
		if r < 0x21 || r > 0x7e {
			return errors.New("only printable ASCII without spaces: anything else may reach vpncli in another encoding")
		}
	}
	return nil
}
