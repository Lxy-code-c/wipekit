package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Device 是一个可擦除目标。文件/镜像也算一种目标（Kind=file），
// 这样在没有真盘的环境里也能把整条链路跑通、写证书。
type Device struct {
	Path      string `json:"path"`
	Name      string `json:"name"`
	Model     string `json:"model,omitempty"`
	Serial    string `json:"serial,omitempty"`
	Kind      string `json:"kind"` // disk / partition / file
	Size      int64  `json:"size"`
	Removable bool   `json:"removable"`
	System    bool   `json:"system"`
	Hint      string `json:"hint,omitempty"`
}

// ConfirmToken 是用户必须亲手输入的确认串：盘用序列号，文件用文件名。
// 输入错误就不许擦，这是防误操作的最后一道。
func (d Device) ConfirmToken() string {
	if d.System {
		return ""
	}
	if d.Kind == "file" {
		return filepath.Base(d.Path)
	}
	if d.Serial != "" {
		return d.Serial
	}
	return strings.TrimPrefix(d.Name, "/dev/")
}

func (d Device) Describe() string {
	parts := []string{d.Name}
	if d.Model != "" {
		parts = append(parts, "型号 "+d.Model)
	}
	if d.Serial != "" {
		parts = append(parts, "序列号 "+d.Serial)
	}
	if d.Size > 0 {
		parts = append(parts, human(d.Size))
	}
	return strings.Join(parts, " · ")
}

var errSystem = errors.New("这是系统盘或系统分区，拒绝擦除")

// Validate 把「能不能动这个目标」的判断集中在一处，命令行和网页用同一套。
func (d Device) Validate(confirm string) error {
	if d.System {
		return errSystem
	}
	if d.Size <= 0 {
		return fmt.Errorf("读不到目标容量，拒绝在未知大小的目标上写数据")
	}
	want := d.ConfirmToken()
	if want == "" {
		return fmt.Errorf("这个目标没有可用的确认串，拒绝擦除")
	}
	if strings.TrimSpace(confirm) != want {
		return fmt.Errorf("确认串不匹配：请输入 %q", want)
	}
	return nil
}

// OpenTarget 打开目标并按实际大小校正 Size。
func OpenTarget(d *Device) (*os.File, error) {
	f, err := os.OpenFile(d.Path, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("打开 %s 失败：%w", d.Path, err)
	}
	size, err := targetSize(f, d.Kind)
	if err != nil {
		f.Close()
		return nil, err
	}
	if size <= 0 {
		f.Close()
		return nil, fmt.Errorf("目标大小是 0，拒绝继续")
	}
	d.Size = size
	return f, nil
}

func targetSize(f *os.File, kind string) (int64, error) {
	if kind == "file" {
		fi, err := f.Stat()
		if err != nil {
			return 0, err
		}
		return fi.Size(), nil
	}
	// 块设备/物理盘：Stat 的 Size 是 0，靠 lseek 到尾部拿真实容量
	n, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, fmt.Errorf("读取目标容量失败：%w", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	return n, nil
}

// FileDevice 把任意路径包成 Device（kind=file），用于镜像/测试。
func FileDevice(path string) (Device, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return Device{}, err
	}
	if !fi.Mode().IsRegular() {
		return Device{}, fmt.Errorf("%s 不是普通文件；块设备请走 list 里给出的条目", path)
	}
	d := Device{Path: path, Name: filepath.Base(path), Kind: "file", Size: fi.Size()}
	d.Hint = "文件/镜像目标：写满这个文件本身，不会碰背后的磁盘"
	return d, nil
}

// findDevice 在已枚举结果里按路径找；找不到再当文件处理。
func findDevice(path string) (Device, error) {
	devs, _ := ListDevices()
	for _, d := range devs {
		if d.Path == path {
			return d, nil
		}
	}
	return FileDevice(path)
}

// scanMounts 给 Linux 用：读出所有挂载点对应的设备，判断目标是不是正被挂着。
func mountPointsOf(devPath string) []string {
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return nil
	}
	defer f.Close()
	real, _ := filepath.EvalSymlinks(devPath)
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		src := fields[0]
		if src == devPath || src == real {
			out = append(out, fields[1])
		}
	}
	return out
}
