//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

type psDisk struct {
	Number    int      `json:"Number"`
	Friendly  string   `json:"FriendlyName"`
	Serial    string   `json:"SerialNumber"`
	Size      int64    `json:"Size"`
	MediaType string   `json:"MediaType"`
	IsSystem  bool     `json:"IsSystem"`
	BusType   string   `json:"BusType"`
	Letters   []string `json:"Letters"`
}

// wmiScript 是非管理员也能跑的兜底：Get-Disk（Storage 模块）在普通权限下
// 常常直接报「拒绝访问」，那样连列表都出不来，用户会以为程序坏了。
const wmiScript = `
$ErrorActionPreference='SilentlyContinue'
function Letters($idx){
  $out=@()
  $parts = Get-CimInstance -Query ("ASSOCIATORS OF {Win32_DiskDrive.DeviceID='\\\\.\\PHYSICALDRIVE"+$idx+"'} WHERE AssocClass=Win32_DiskDriveToDiskPartition")
  foreach($p in $parts){
    $lds = Get-CimInstance -Query ("ASSOCIATORS OF {Win32_DiskPartition.DeviceID='"+$p.DeviceID+"'} WHERE AssocClass=Win32_LogicalDiskToPartition")
    foreach($l in $lds){ if($l.DeviceID){ $out += $l.DeviceID.Substring(0,2) } }
  }
  return ,$out
}
$sysIndex = -1
$ld = Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='"+$env:SystemDrive+"'")
$dp = Get-CimInstance -Query ("ASSOCIATORS OF {Win32_LogicalDisk.DeviceID='"+$env:SystemDrive+"'} WHERE AssocClass=Win32_LogicalDiskToPartition")
$dd = Get-CimInstance -Query ("ASSOCIATORS OF {Win32_DiskPartition.DeviceID='"+$dp.DeviceID+"'} WHERE AssocClass=Win32_DiskDriveToDiskPartition")
if($dd){ $sysIndex = [int]$dd.Index }
$list=@()
foreach($d in Get-CimInstance Win32_DiskDrive){
  $list += [pscustomobject]@{
    Number=[int]$d.Index; FriendlyName=$d.Model; SerialNumber=$d.SerialNumber;
    Size=[int64]$d.Size; MediaType=$d.MediaType; IsSystem=($sysIndex -lt 0 -or $sysIndex -eq [int]$d.Index);
    BusType=$d.InterfaceType; Letters=@(Letters ([int]$d.Index))
  }
}
$list | ConvertTo-Json -Compress -Depth 4
`

func parseDisks(raw string) ([]psDisk, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if strings.HasPrefix(raw, "[") {
		var many []psDisk
		if err := json.Unmarshal([]byte(raw), &many); err != nil {
			return nil, err
		}
		return many, nil
	}
	var one psDisk
	if err := json.Unmarshal([]byte(raw), &one); err != nil {
		return nil, err
	}
	return []psDisk{one}, nil
}

func ListDevices() ([]Device, error) {
	ps := powershell()
	script := "Get-Disk | Select-Object Number,FriendlyName,SerialNumber,Size,MediaType,IsSystem,BusType,@{n='Letters';e={@(Get-Partition -DiskNumber $_.Number | Where-Object DriveLetter | ForEach-Object { $_.DriveLetter+':' })}} | ConvertTo-Json -Compress -Depth 4"
	viaWMI := false
	var many []psDisk
	out, err := exec.Command(ps, "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err == nil {
		many, err = parseDisks(string(out))
	}
	if err != nil || len(many) == 0 {
		// Get-Disk 在普通权限下常直接拒绝，或者输出被截成半截 JSON：
		// 两种都换 WMI 兜底，而不是把解析错误直接甩给用户。
		out, werr := exec.Command(ps, "-NoProfile", "-NonInteractive", "-Command", wmiScript).Output()
		if werr != nil {
			return nil, fmt.Errorf("读取磁盘列表失败（Get-Disk 与 WMI 都不通，可能缺少 PowerShell）：%v", werr)
		}
		many, err = parseDisks(string(out))
		if err != nil {
			return nil, fmt.Errorf("解析磁盘列表失败（WMI 输出不是合法 JSON）：%v", err)
		}
		viaWMI = true
	}
	var res []Device
	for _, d := range many {
		dev := Device{
			Path: fmt.Sprintf(`\\.\PhysicalDrive%d`, d.Number),
			Name: fmt.Sprintf("磁盘 %d", d.Number), Kind: "disk",
			Model: strings.TrimSpace(d.Friendly), Serial: strings.TrimSpace(d.Serial),
			Size: d.Size, Removable: strings.EqualFold(d.MediaType, "Removable") ||
				strings.EqualFold(d.BusType, "USB"),
			System: d.IsSystem,
		}
		for _, l := range d.Letters {
			if strings.TrimSpace(l) != "" {
				dev.Letters = append(dev.Letters, strings.TrimSpace(l))
			}
		}
		if dev.System {
			if viaWMI {
				dev.Hint = "系统盘；WMI 兜底读不到系统盘编号时也会保守标记为系统盘并拒绝"
			} else {
				dev.Hint = "系统盘：擦它等于把 Windows 一起擦掉，程序拒绝"
			}
		} else if viaWMI {
			dev.Hint = "以普通权限读取：写盘仍需要管理员；列表只用于核对，别据此判断系统盘"
		}
		res = append(res, dev)
	}
	return res, nil
}

func systemPaths() []string { return nil }

func powershell() string {
	for _, p := range []string{
		`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		"powershell.exe",
	} {
		if _, err := exec.LookPath(p); err == nil {
			return p
		}
	}
	return "powershell.exe"
}

// ---------- 写盘前把卷锁住并卸下 ----------
//
// 直接往 \\.\PhysicalDriveN 写，如果上面的卷还挂载着，Windows 会拒绝，或者
// 缓存里的旧内容在卸载时写回，覆盖结果不可信。标准做法是逐卷
// FSCTL_LOCK_VOLUME + FSCTL_DISMOUNT_VOLUME，并把这些句柄保持到擦除结束。

var (
	procDeviceIoControl = syscall.NewLazyDLL("kernel32.dll").NewProc("DeviceIoControl")
	heldMu              sync.Mutex
	heldVolumes         []*os.File
)

const (
	fsctlLockVolume     = 0x00090018
	fsctlDismountVolume = 0x00090020
)

func deviceIoControl(h uintptr, code uint32) error {
	var out uint32
	r, _, err := procDeviceIoControl.Call(h, uintptr(code), 0, 0, 0, 0, uintptr(unsafe.Pointer(&out)), 0)
	if r == 0 {
		if err != nil && err != syscall.Errno(0) {
			return err
		}
		return fmt.Errorf("DeviceIoControl 0x%x 失败", code)
	}
	return nil
}

func prepareDisk(d *Device, force bool) error {
	if d.Kind == "file" {
		return nil
	}
	if len(d.Letters) == 0 {
		return fmt.Errorf("没读到这个磁盘上的卷（可能全是未分配空间）：需要管理员权限才能安全卸卷后再覆盖")
	}
	var problems []string
	for _, l := range d.Letters {
		if l == "" {
			continue
		}
		f, err := os.OpenFile(`\\.\`+l, os.O_RDWR, 0)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s 打不开：%v", l, err))
			continue
		}
		if err := deviceIoControl(f.Fd(), fsctlLockVolume); err != nil {
			if !force {
				f.Close()
				problems = append(problems, fmt.Sprintf("%s 锁不住（可能有页面文件或程序正在用）：%v", l, err))
				continue
			}
		}
		if err := deviceIoControl(f.Fd(), fsctlDismountVolume); err != nil {
			if !force {
				f.Close()
				problems = append(problems, fmt.Sprintf("%s 卸不下：%v", l, err))
				continue
			}
		}
		heldMu.Lock()
		heldVolumes = append(heldVolumes, f)
		heldMu.Unlock()
	}
	if len(problems) > 0 && !force {
		releaseHeldVolumes()
		return fmt.Errorf("卷还没准备好，拒绝写入（加 --force 可强行继续，后果自负）：%s", strings.Join(problems, "；"))
	}
	return nil
}

func releaseHeldVolumes() {
	heldMu.Lock()
	defer heldMu.Unlock()
	for _, f := range heldVolumes {
		_ = f.Close()
	}
	heldVolumes = nil
}
