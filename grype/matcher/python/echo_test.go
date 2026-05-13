package python

import "testing"

func TestHasEchoPatchMarker(t *testing.T) {
	cases := []struct {
		version string
		want    bool
	}{
		// positive: PEP 440 local segment with echo.N
		{"5.2.1+echo.1", true},
		{"5.2.1+echo.42", true},
		{"0.0.0+echo.0", true},
		{"1!2.3.4+echo.7", true}, // PEP 440 epoch prefix
		{"5.2.1.post1+echo.1", true},
		{"5.2.1-dev0+echo.2", true},
		{"5.2.1+ubuntu.1+echo.3", true}, // marker appears after another local label

		// negative: no echo marker
		{"5.2.1", false},
		{"5.2.1+echo", false},     // missing .N
		{"5.2.1+echo.", false},    // missing digits
		{"5.2.1+echox.1", false},  // not exactly "echo"
		{"5.2.1+ECHO.1", false},   // case-sensitive (PEP 440 local segments are lowercased)
		{"5.2.1+local", false},
		{"5.2.1+echo1", false}, // missing dot
		{"", false},
	}

	for _, tc := range cases {
		t.Run(tc.version, func(t *testing.T) {
			got := hasEchoPatchMarker(tc.version)
			if got != tc.want {
				t.Errorf("hasEchoPatchMarker(%q) = %v, want %v", tc.version, got, tc.want)
			}
		})
	}
}
