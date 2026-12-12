//go:build darwin

package main

import (
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

var diskNodeRe = regexp.MustCompile(`/dev/disk\d+`)

// macOS：先 diskutil list 找出所有 /dev/diskN，再逐盘用 `diskutil info -plist`
// 取精确容量、型号、是否整盘。plist 与系统语言无关；以前按英文文本键解析，
// 中文 macOS 上直接读不到容量，整块盘都被判成「容量未知」。
func ListDevices() ([]Device, error) {
	out, err := exec.Command("diskutil", "list").Output()
	if err != nil {
		return nil, fmt.Errorf("diskutil 不可用：%v", err)
	}
	// 只收「以 /dev/diskN 开头」的行，再按 Whole 过滤掉分区；
	// 不再依赖行里的 physical/internal 英文标记（那些会随语言变）。
	seen := map[string]bool{}
	var nodes []string
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !diskNodeRe.MatchString(fields[0]) {
			continue
		}
		n := strings.TrimSuffix(fields[0], ":")
		if !seen[n] {
			seen[n] = true
			nodes = append(nodes, n)
		}
	}

	bootWhole := bootWholeDisk()
	var res []Device
	for _, node := range nodes {
		info, err := exec.Command("diskutil", "info", "-plist", node).Output()
		if err != nil {
			res = append(res, Device{Path: node, Name: strings.TrimPrefix(node, "/dev/"), Kind: "disk",
				Hint: "读不到这个盘的容量（diskutil info 失败），拒绝擦除"})
			continue
		}
		di := diskInfoFromPlist(parseDiskutilPlist(info))
		if di.Whole == false && di.Size > 0 && di.Model != "" {
			// 明确读到「不是整盘」：分区不列在磁盘列表里，避免误点
			continue
		}
		d := Device{
			Path: node, Name: strings.TrimPrefix(node, "/dev/"), Kind: "disk",
			Model: di.Model, Serial: di.Serial, Size: di.Size,
			Removable: di.Ejectable || !di.Internal,
		}
		if d.Model == "" {
			d.Model = "(未报告型号)"
		}
		if node == bootWhole {
			d.System = true
			d.Hint = "系统盘：擦它等于把 macOS 一起擦掉，程序拒绝"
		} else if d.Size <= 0 {
			d.Hint = "容量未知，拒绝擦除"
		}
		res = append(res, d)
	}
	if len(res) == 0 {
		return nil, fmt.Errorf("没有解析到物理整盘；请直接用 --target /dev/diskN")
	}
	return res, nil
}

// bootWholeDisk 找「/ 所在的整盘」（/dev/diskN）。
func bootWholeDisk() string {
	out, err := exec.Command("diskutil", "info", "-plist", "/").Output()
	if err != nil {
		return ""
	}
	m := parseDiskutilPlist(out)
	id := firstNonEmpty(m["ParentWholeDisk"], "")
	if id == "" {
		return ""
	}
	if strings.HasPrefix(id, "/dev/") {
		return id
	}
	return "/dev/" + id
}

func systemPaths() []string { return nil }
