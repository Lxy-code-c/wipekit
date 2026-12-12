//go:build linux

package main

import (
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
		removable := strings.TrimSpace(readStr(filepath.Join(base, "removable"))) == "1"
		path := "/dev/" + name
		d := Device{
			Path: path, Name: name, Kind: "disk", Size: size,
			Model: strings.TrimSpace(vendor + " " + model), Serial: serial, Removable: removable,
		}
		if d.Model == "" {
			d.Model = "(未报告型号)"
		}
		// 根在分区上时（/dev/sda3、/dev/nvme0n1p2），父盘也算系统盘。
		// 用 sameDisk 而不是 strings.Contains：Contains("nvme0n1") 会把 nvme0n10 也算进去。
		sys := path == rootSrc || sameDisk(rootSrc, path)
		if sys {
			d.System = true
			d.Hint = "系统盘：擦它等于把本机系统一起擦掉，程序拒绝"
		}
		if _, err := os.Stat(path); err != nil && !sys {
			d.Hint = "需要管理员权限才能打开这个设备"
		}
		out = append(out, d)

		// 分区也要列：只给整盘的话，用户手里只有 /dev/sda1 时会被当成
		// 「没枚举到的设备」而拒绝，实际上分区是合法的擦除目标。
		parts, _ := os.ReadDir(base)
		for _, pe := range parts {
			pn := pe.Name()
			if pn == name || !strings.HasPrefix(pn, name) {
				continue
			}
			// sda1 / nvme0n1p2：名字后面只能接数字，或 p+数字
			rest := pn[len(name):]
			ok := digitsOnly(rest) || (rest[0] == 'p' && digitsOnly(rest[1:]))
			if !ok {
				continue
			}
			ps, _ := readInt(filepath.Join(base, pn, "size"))
			psize := ps * 512
			if psize <= 0 {
				continue
			}
			ppath := "/dev/" + pn
			pd := Device{
				Path: ppath, Name: pn, Kind: "partition", Size: psize,
				Model: d.Model, Serial: d.Serial, Removable: removable,
			}
			if ppath == rootSrc || sameDisk(rootSrc, ppath) {
				pd.System = true
				pd.Hint = "系统分区：擦它会把正在运行的系统一起擦坏，程序拒绝"
			} else {
				pd.Hint = "分区目标：只覆盖这一块分区，同一块盘的其它分区不受影响"
			}
			if _, err := os.Stat(ppath); err != nil && !pd.System {
				pd.Hint = "需要管理员权限才能打开这个分区"
			}
			out = append(out, pd)
		}
	}
	return out, nil
}

func readStr(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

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
