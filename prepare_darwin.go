//go:build darwin

package main

// macOS 的 /dev/diskN 被挂载时，open 成功但写会被内核拒绝；
// 这里不做额外动作，靠写错误如实报出来（界面会显示 errno）。
func prepareDisk(d *Device, force bool) error { return nil }

func releaseHeldVolumes() {}
