//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ListDevices 枚举真实块设备：从 /sys/block 读名字、容量、型号、序列号、是否可移动，
// 并对比 /proc/mounts 判断哪个是系统盘。
func ListDevices() ([]Device, error) {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return nil, err
	}
	rootSrc := rootSource()
	var out []Device
	for _, e := range entries {
		name := e.Name()
		// loop / ram / dm- 之类不列：擦它们没有意义，还容易误伤
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") ||
			strings.HasPrefix(name, "dm-") || strings.HasPrefix(name, "sr") ||
			strings.HasPrefix(name, "zram") || strings.HasPrefix(name, "md") ||
			strings.HasPrefix(name, "nbd") {
			continue
		}
		base := filepath.Join("/sys/block", name)
		sectors, _ := readInt(filepath.Join(base, "size"))
		size := sectors * 512
		if size <= 0 {
			continue
		}
		model := strings.TrimSpace(readStr(filepath.Join(base, "device/model")))
		vendor := strings.TrimSpace(readStr(filepath.Join(base, "device/vendor")))
		serial := strings.TrimSpace(readStr(filepath.Join(base, "device/serial")))
		removable := readStr(filepath.Join(base, "removable")) == "1\n" || readStr(filepath.Join(base, "removable")) == "1"
		path := "/dev/" + name
		d := Device{
			Path: path, Name: name, Kind: "disk", Size: size,
			Model: strings.TrimSpace(vendor + " " + model), Serial: serial, Removable: removable,
		}
		if d.Model == "" {
			d.Model = "(未报告型号)"
		}
		sys := path == rootSrc
		if !sys {
			// 分区上的根目录情况：父盘也算系统盘
			if rootSrc != "" {
				if strings.Contains(rootSrc, name) {
					sys = true
				}
			}
		}
		if sys {
			d.System = true
			d.Hint = "系统盘：擦它等于把本机系统一起擦掉，程序拒绝"
		}
		if _, err := os.Stat(path); err != nil {
			d.Hint = "需要管理员权限才能打开这个设备"
		}
		parts := listPartitions(base)
		out = append(out, d)
		_ = parts
	}
	return out, nil
}

func listPartitions(base string) []string {
	ents, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "loop") || strings.HasPrefix(e.Name(), "holder") {
			continue
		}
		p := filepath.Join(base, e.Name()); f, err := os.Stat(p)
		if err != nil || !f.IsDir() {
			continue
		}
	}
	return out
}

func readStr(p string) string { b, err := os.ReadFile(p); if err != nil { return "" }; return string(b) }

func readInt(p string) (int64, error) {
	s := strings.TrimSpace(readStr(p))
	return strconv.ParseInt(s, 10, 64)
}

// rootSource 取 / 对应的块设备名（形如 /dev/nvme0n1 或 /dev/sda3）。
func rootSource() string {
	b, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == "/" {
			if real, err := filepath.EvalSymlinks(fields[0]); err == nil {
				return real
			}
			return fields[0]
		}
	}
	return ""
}

func systemPaths() []string {
	src := rootSource()
	if src == "" {
		return nil
	}
	return []string{src}
}

var _ = fmt.Sprintf
