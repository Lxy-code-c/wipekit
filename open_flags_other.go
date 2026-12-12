//go:build !linux

package main

import "os"

func openFlagsFor(kind string) int { return os.O_RDWR }

func isBusyErr(err error) bool {
	s := err.Error()
	return containsAny(s, "busy", "in use", "being used", "拒绝访问", "used by another process")
}

func containsAny(s string, subs ...string) bool {
	for _, x := range subs {
		if len(x) > 0 && (len(s) >= len(x)) && indexOf(s, x) >= 0 {
			return true
		}
	}
	return false
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func onTargetClosed() {}
