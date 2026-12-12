//go:build darwin

package main

import (
	"fmt"
	"os/exec"
	"strings"
)

// macOS：先 diskutil list 找物理整盘，再逐个 diskutil info 取精确容量、型号、
// 是否可弹出。容量拿不到就明确说拿不到，绝不把 Size=0 的盘当成"可擦"。
func ListDevices() ([]Device, error) {
	out, err := exec.Command("diskutil", "list").Output()
	if err != nil {
		return nil, fmt.Errorf("diskutil 不可用：%v", err)
	}
	var nodes []string
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasPrefix(fields[0], "/dev/disk") {
			continue
		}
		if !strings.Contains(line, "physical") && !strings.Contains(line, "internal") {
			continue
		}
		nodes = append(nodes, strings.TrimSuffix(fields[0], ":"))
	}
	var res []Device
	for _, node := range nodes {
		info, err := exec.Command("diskutil", "info", node).Output()
		if err != nil {
			// 单个盘读不到信息不影响其他盘；但这条会标成"容量未知"并被拒绝擦除
			res = append(res, Device{Path: node, Name: strings.TrimPrefix(node, "/dev/"), Kind: "disk",
				Hint: "读不到这个盘的容量（diskutil info 失败），拒绝擦除"})
			continue
		}
		di := parseDiskutilInfo(string(info))
		d := Device{
			Path: node, Name: strings.TrimPrefix(node, "/dev/"), Kind: "disk",
			Model: di.Model, Serial: di.Serial, Size: di.Size,
			Removable: di.Ejectable || !di.Internal,
		}
		if d.Model == "" {
			d.Model = "(未报告型号)"
		}
		if d.Size <= 0 {
			d.Hint = "容量未知，拒绝擦除"
		}
		res = append(res, d)
	}
	if len(res) == 0 {
		return nil, fmt.Errorf("没有解析到物理整盘；请直接用 --target /dev/diskN")
	}
	return res, nil
}

func systemPaths() []string { return nil }
