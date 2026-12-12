//go:build darwin

package main

import (
	"fmt"
	"os/exec"
	"strings"
)

// macOS 上引导用户用 diskutil 的列表，自己只读 /dev/disk 名称与容量。
func ListDevices() ([]Device, error) {
	out, err := exec.Command("diskutil", "list").Output()
	if err != nil {
		return nil, fmt.Errorf("diskutil 不可用：%v", err)
	}
	var res []Device
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || !strings.HasPrefix(fields[0], "/dev/disk") {
			continue
		}
		name := strings.TrimSuffix(fields[0], ":")
		res = append(res, Device{Path: name, Name: strings.TrimSuffix(fields[len(fields)-1], "*"), Kind: "disk",
			Model: strings.Join(fields[2:len(fields)-1], " "), Hint: "容量与序列号请用 diskutil info 核对"})
	}
	if len(res) == 0 {
		return nil, fmt.Errorf("没有解析到磁盘；请直接用 --target /dev/diskN")
	}
	return res, nil
}

func systemPaths() []string { return nil }
