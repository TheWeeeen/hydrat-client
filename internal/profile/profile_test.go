package profile

import (
	"strings"
	"testing"
)

func TestDesktopValidation(t *testing.T) {
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	const good = "\ufeff[Interface]\r\nPrivateKey = " + key + "\r\nAddress = 10.44.0.2/32\r\n[Peer]\r\nPublicKey = " + key + "\r\nEndpoint = [2001:db8::1]:51820\r\n"
	for _, tc := range []struct{ name, body, invalid string }{
		{"valid", good, ""},
		{"key length", strings.Replace(good, key, "YQ==", 1), "PrivateKey"},
		{"address", strings.Replace(good, "10.44.0.2/32", "10.44.0.2/33", 1), "Address"},
		{"endpoint", strings.Replace(good, "[2001:db8::1]", "", 1), "Endpoint"},
		{"preshared", good + "PresharedKey = " + key, "PresharedKey"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Parse([]byte(tc.body))
			if err == nil {
				err = p.Validate()
			}
			if tc.invalid == "" && err != nil || tc.invalid != "" && (err == nil || !strings.Contains(err.Error(), tc.invalid)) {
				t.Fatalf("expected %q, got %v", tc.invalid, err)
			}
		})
	}
}
