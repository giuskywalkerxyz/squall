package cli

import (
	"bytes"
	"strings"
	"testing"
)

// A non-terminal writer (pipe, file, test buffer) must get plain ASCII with no
// ANSI escapes, so redirected output stays clean.
func TestWriteBannerPlainToBuffer(t *testing.T) {
	var buf bytes.Buffer
	writeBanner(&buf)
	out := buf.String()
	if strings.ContainsRune(out, '\x1b') {
		t.Errorf("banner to a non-terminal buffer contains ANSI escapes:\n%q", out)
	}
	for _, want := range []string{"_/ / /", "multi-vector", "stress tester"} {
		if !strings.Contains(out, want) {
			t.Errorf("banner missing %q:\n%s", want, out)
		}
	}
}

func TestColorEnabledNonTerminal(t *testing.T) {
	var buf bytes.Buffer
	if colorEnabled(&buf) {
		t.Error("colorEnabled(*bytes.Buffer) = true, want false for a non-terminal writer")
	}
}
