package mcp

import (
	"log/slog"
	"testing"
)

// LCM darf an IPv6 gebunden sein, dann muss auch der MCP-Port aufgehen.
func TestPrepareBindetIPv4UndIPv6(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1", "::"} {
		t.Run(host, func(t *testing.T) {
			s := &Server{logger: slog.Default()}
			_, abort, err := s.Prepare(true, host, 19377, false)
			if err != nil {
				t.Fatalf("Prepare: %v", err)
			}
			abort()
		})
	}
}
