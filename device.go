package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Device 是一个可擦除目标。文件/镜像也算一种目标（Kind=file），
// 这样在没有真盘的环境里也能把整条链路跑通、写证书。
type Device struct {
	Path      string   `json:"path"`
	Name      string   `json:"name"`
	Model     string   `json:"model,omitempty"`
	Serial    string   `json:"serial,omitempty"`
	Kind      string   `json:"kind"` // disk / partition / file
	Size      int64    `json:"size"`
	Removable bool     `json:"removable"`
	System    bool     `json:"system"`
	Letters   []string `json:"letters,omitempty"` // Windows 上这个盘挂着的卷（D: 之类）
	Hint      string   `json:"hint,omitempty"`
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

// OpenTarget 打开目标并按实际大小校正 Size。force=false 时遇到"还挂着/被占用"
// 一律拒绝；块设备优先独占打开，让内核替我们挡掉正在使用的设备。
func OpenTarget(d *Device, force bool) (*os.File, error) {
	f, err := os.OpenFile(d.Path, openFlagsFor(d.Kind), 0)
	if err != nil {
		if d.Kind != "file" && isBusyErr(err) {
			return nil, fmt.Errorf("目标正被占用（可能还挂载着，或没有管理员权限）：%v；先卸载、关掉占用它的程序再试", err)
		}
		return nil, fmt.Errorf("打开 %s 失败：%w", d.Path, err)
	}
	// Windows：锁卷 + 卸卷，句柄要保持到整块盘写完
	if err := prepareDisk(d, force); err != nil {
		f.Close()
		return nil, err
	}
	size, err := targetSize(f, d.Kind)
	if err != nil {
		f.Close()
		onTargetClosed()
		return nil, err
	}
	if size <= 0 {
		f.Close()
		onTargetClosed()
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

// sameDisk 判断挂载源是不是这块盘（或其某个分区）：
// /dev/sda3 属于 /dev/sda；/dev/nvme0n1p2 属于 /dev/nvme0n1；
// /dev/nvme0n10 不属于 /dev/nvme0n1（这条最容易写错，写错会少挡一个挂载盘）。
func sameDisk(src, dev string) bool {
	if src == "" || dev == "" || src == dev {
		return src == dev
	}
	if !strings.HasPrefix(src, dev) {
		return false
	}
	rest := src[len(dev):]
	if rest == "" {
		return true
	}
	if rest[0] == 'p' {
		return digitsOnly(rest[1:])
	}
	if digitsOnly(rest) {
		// 设备名本身以数字结尾（nvme0n1），后面跟数字就不是分区而是另一块盘
		return dev[len(dev)-1] < '0' || dev[len(dev)-1] > '9'
	}
	return false
}

func digitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// 枚举结果缓存 2 秒：界面上「自定义趟数」每敲一个键都会重算方案，
// 不缓存的话一次输入能拉起好几次 PowerShell（每次 200–500 ms）。
var (
	devCacheMu  sync.Mutex
	devCache    []Device
	devCacheAt  time.Time
	devCacheErr error
)

const devCacheTTL = 2 * time.Second

func ListDevicesCached() ([]Device, error) {
	devCacheMu.Lock()
	defer devCacheMu.Unlock()
	if time.Since(devCacheAt) < devCacheTTL && devCache != nil {
		return devCache, devCacheErr
	}
	devs, err := ListDevices()
	devCache, devCacheErr, devCacheAt = devs, err, time.Now()
	return devs, err
}

// InvalidateDeviceCache 供「刷新磁盘列表」按钮与擦除结束后强制重读
func InvalidateDeviceCache() {
	devCacheMu.Lock()
	devCacheAt = time.Time{}
	devCacheMu.Unlock()
}

// findDevice 在已枚举结果里按路径找；找不到再当文件处理。
func findDevice(path string) (Device, error) {
	devs, lerr := ListDevicesCached()
	for _, d := range devs {
		if d.Path == path {
			return d, nil
		}
	}
	// 长得像设备路径却没被枚举出来：不要退回"普通文件"再给一句
	// "不是普通文件"，那会让人以为是路径写错，实际多半是权限/枚举被过滤
	if strings.HasPrefix(path, "/dev/") || strings.HasPrefix(path, `\\.\`) {
		msg := "这个设备没有被枚举出来，可能是缺少管理员权限，或者它被过滤规则排除了（如 loop/ram/md）"
		if lerr != nil {
			msg += "；枚举本身也失败了：" + lerr.Error()
		}
		return Device{}, fmt.Errorf("%s", msg)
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
		if src == devPath || src == real || sameDisk(src, devPath) || sameDisk(real, devPath) {
			out = append(out, fields[1])
		}
	}
	return out
}
