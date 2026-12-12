package main

import (
	"regexp"
	"strconv"
	"strings"
)

// diskInfo 是从 `diskutil info` 文本里抽出来的可核对字段。
// 单独放在无 build tag 的文件里，是为了能在 Linux 上直接用文本样例做单测。
type diskInfo struct {
	Node      string
	Model     string
	Serial    string
	Size      int64
	Ejectable bool
	Internal  bool
	Whole     bool
}

var bytesRe = regexp.MustCompile(`\((\d+)\s+Bytes\)`)

func parseDiskutilInfo(out string) diskInfo {
	var di diskInfo
	for _, line := range strings.Split(out, "\n") {
		i := strings.Index(line, ":")
		if i < 0 {
			continue
		}
		key := strings.TrimSpace(line[:i])
		val := strings.TrimSpace(line[i+1:])
		switch key {
		case "Device Node":
			di.Node = val
		case "Device / Media Name":
			di.Model = val
		case "Media Serial Number", "Device Serial Number":
			if di.Serial == "" {
				di.Serial = val
			}
		case "Disk Size":
			if m := bytesRe.FindStringSubmatch(val); m != nil {
				if n, err := strconv.ParseInt(m[1], 10, 64); err == nil {
					di.Size = n
				}
			}
		case "Ejectable":
			di.Ejectable = val == "Yes"
		case "Internal":
			di.Internal = val == "Yes"
		case "Whole":
			di.Whole = val == "Yes"
		}
	}
	return di
}
