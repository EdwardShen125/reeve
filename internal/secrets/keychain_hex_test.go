//go:build darwin || windows

package secrets

import "strings"

// hexOf is the node id the real-keychain tests use on the platforms that
// have one (on the others nothing builds it, and lint would name it unused).
func hexOf(s string) string {
	const digits = "0123456789abcdef"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteByte(digits[s[i]>>4])
		b.WriteByte(digits[s[i]&15])
	}
	return b.String()
}
