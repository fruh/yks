//go:build linux || darwin

package main

import (
	"errors"
	"strings"
	"testing"
)

func TestHidHint(t *testing.T) {
	base := errors.New("ykman otp calculate failed: exit status 1")
	if err := hidHint(base, "WARNING: Failed opening device", "darwin", 0); err == nil ||
		!errors.Is(err, base) || !strings.Contains(err.Error(), "Input Monitoring") || !strings.Contains(err.Error(), "quit and reopen") {
		t.Fatalf("darwin + HID failure of unknown cause must explain Input Monitoring: %v", err)
	}
	if err := hidHint(base, "ERROR: Failed to connect to the device", "darwin", 0); !strings.Contains(err.Error(), "Input Monitoring") {
		t.Fatalf("second ykman phrase: %v", err)
	}
	if err := hidHint(base, "WARNING: Failed opening device", "linux", 0); err != base {
		t.Fatalf("linux must be untouched: %v", err)
	}
	if err := hidHint(base, "touch timed out", "darwin", 0); err != base {
		t.Fatalf("other failures must be untouched: %v", err)
	}
	if err := hidHint(nil, "WARNING: Failed opening device", "darwin", 0); err != nil {
		t.Fatalf("nil stays nil: %v", err)
	}
}

func TestHidHintByCode(t *testing.T) {
	base := errors.New("fail")
	out := "WARNING: Failed opening device"
	cases := []struct {
		code      uint32
		want, not string
	}{
		{ioReturnNotPermitted, "Input Monitoring", "Yubico Authenticator"},
		{ioReturnNotPrivileged, "Input Monitoring", "Yubico Authenticator"},
		{ioReturnExclusiveAccess, "Yubico Authenticator", "Input Monitoring"},
		{ioReturnBusy, "replug", "Input Monitoring"},
		{0, "Input Monitoring", ""},
		{0xE00002BC, "0xE00002BC", "Input Monitoring"},
	}
	for _, c := range cases {
		err := hidHint(base, out, "darwin", c.code)
		if !errors.Is(err, base) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("code 0x%X: want %q in %v", c.code, c.want, err)
		}
		if c.not != "" && strings.Contains(err.Error(), c.not) {
			t.Errorf("code 0x%X: must not mention %q: %v", c.code, c.not, err)
		}
	}
	if err := hidHint(base, out, "darwin", 0); !strings.Contains(err.Error(), "--log-level DEBUG") {
		t.Errorf("unknown cause must show the diagnostic command: %v", err)
	}
}

func TestHidHintAfterSuccess(t *testing.T) {
	ykmanWorked = true
	defer func() { ykmanWorked = false }()
	base := errors.New("fail")
	err := hidHint(base, "WARNING: Failed opening device", "darwin", 0)
	if strings.Contains(err.Error(), "Input Monitoring") || !strings.Contains(err.Error(), "replug") {
		t.Fatalf("after a success, blame a busy key, not the permission: %v", err)
	}
	// A known code wins over the guess.
	err = hidHint(base, "WARNING: Failed opening device", "darwin", ioReturnExclusiveAccess)
	if !strings.Contains(err.Error(), "Yubico Authenticator") {
		t.Fatalf("exclusive access must be named even after a success: %v", err)
	}
}

func TestParseIOReturn(t *testing.T) {
	trace := "WARNING 10:02:33.123 [ykman.device.add:179] Failed opening device\n" +
		"Traceback (most recent call last):\n" +
		"  File \"ykman/device.py\", line 171, in add\n" +
		"    with dev.open_connection(conn_type) as conn:\n" +
		"  File \"ykman/hid/macos.py\", line 186, in __init__\n" +
		"    raise OSError(f\"Failed to open device for communication: {result}\")\n" +
		"OSError: Failed to open device for communication: 3758097122\n"
	if got := parseIOReturn(trace); got != ioReturnNotPermitted {
		t.Errorf("unsigned form: got 0x%X", got)
	}
	if got := parseIOReturn("OSError: Failed to open device for communication: -536870203"); got != ioReturnExclusiveAccess {
		t.Errorf("signed form: got 0x%X", got)
	}
	if got := parseIOReturn("WARNING: Failed opening device\nERROR: something else"); got != 0 {
		t.Errorf("no code: got 0x%X", got)
	}
	if got := parseIOReturn(""); got != 0 {
		t.Errorf("empty: got 0x%X", got)
	}
}
