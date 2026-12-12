//go:build linux

package main

import (
	"errors"
	"os"
	"syscall"
)

// 块设备用 O_EXCL 独占打开：内核会直接拒绝已挂载/被使用的设备，
// 比"先查 /proc/mounts 再打开"更可靠（中间有竞态）。
func openFlagsFor(kind string) int {
	if kind == "file" {
		return os.O_RDWR
	}
	return os.O_RDWR | syscall.O_EXCL
}

func isBusyErr(err error) bool { return errors.Is(err, syscall.EBUSY) }

func prepareDisk(d *Device, force bool) error { return nil }
func onTargetClosed()                         {}

func releaseHeldVolumes() {}
