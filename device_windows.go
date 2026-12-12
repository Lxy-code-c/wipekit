//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
)

type psDisk struct {
	Number    int    `json:"Number"`
	Friendly  string `json:"FriendlyName"`
	Serial    string `json:"SerialNumber"`
	Size      int64  `json:"Size"`
	MediaType string `json:"MediaType"`
	IsSystem  bool   `json:"IsSystem"`
	BusType   string `json:"BusType"`
}

// ListDevices 用 PowerShell 的 Get-Disk（Win8+/Server2012+ 自带）。
// 拿不到就明确报错，不假装有列表。
func ListDevices() ([]Device, error) {
	ps := powershell()
	out, err := exec.Command(ps, "-NoProfile", "-NonInteractive", "-Command",
		"Get-Disk | Select-Object Number,FriendlyName,SerialNumber,Size,MediaType,IsSystem,BusType | ConvertTo-Json -Compress").Output()
	if err != nil {
		return nil, fmt.Errorf("读取磁盘列表失败（需要管理员权限或系统缺少 Get-Disk）：%v", err)
	}
	raw := strings.TrimSpace(string(out))
	var one psDisk
	var many []psDisk
	if strings.HasPrefix(raw, "[") {
		if err := json.Unmarshal(out, &many); err != nil {
			return nil, err
		}
	} else if raw != "" {
		if err := json.Unmarshal(out, &one); err != nil {
			return nil, err
		}
		many = []psDisk{one}
	}
	var res []Device
	for _, d := range many {
		dev := Device{
			Path: fmt.Sprintf(`\\.\PhysicalDrive%d`, d.Number),
			Name: fmt.Sprintf("磁盘 %d", d.Number), Kind: "disk",
			Model: strings.TrimSpace(d.Friendly), Serial: strings.TrimSpace(d.Serial),
			Size: d.Size, Removable: strings.EqualFold(d.MediaType, "Removable") ||
				strings.EqualFold(d.BusType, "USB"), System: d.IsSystem,
		}
		if dev.System {
			dev.Hint = "系统盘：擦它等于把 Windows 一起擦掉，程序拒绝"
		}
		res = append(res, dev)
	}
	return res, nil
}

func managedDrives() []string { return nil }

func systemPaths() []string {
	return nil
}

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
