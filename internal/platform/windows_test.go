//go:build windows

package platform

import "testing"

func TestElevationArgs(t *testing.T) {
	const address = "127.0.0.1:51423"
	const folder = `C:\Users\Test User\AppData\Roaming\hydrat-client\`
	const want = `-desktop-elevated 127.0.0.1:51423 "C:\Users\Test User\AppData\Roaming\hydrat-client\\"`
	if got := elevationArgs(address, folder); got != want {
		t.Fatalf("want %q, got %q", want, got)
	}
}
