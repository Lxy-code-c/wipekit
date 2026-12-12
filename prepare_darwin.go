//go:build darwin

package main

import (
	"fmt"
	"os/exec"
	"strings"
)

// macOS 写 /dev/diskN 之前必须先卸载盘上的卷：卷还挂载着时写原始扇区
// 要么被内核拒绝，要么缓存里的旧内容在卸载时写回，覆盖结果不可信。
func prepareDisk(d *Device, force bool) error {
	if d.Kind == "file" {
		return nil
	}
	out, err := exec.Command("diskutil", "unmountDisk", d.Path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("卸载 %s 失败（多半还有卷挂着，或没有管理员权限）：%s %v",
			d.Path, strings.TrimSpace(string(out)), err)
	}
	return nil
}

func releaseHeldVolumes() {}
