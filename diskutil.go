package main

import (
	"bytes"
	"encoding/xml"
	"io"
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

// parseDiskutilPlist 解析 `diskutil info -plist` 的 XML。
// 用 plist 而不是文本，是因为文本键名会随系统语言变（中文 macOS 上
// "Device Node" 会变成「设备节点」，按英文键解析直接拿到 0 字节容量）。
func parseDiskutilPlist(b []byte) map[string]string {
	m := map[string]string{}
	dec := xml.NewDecoder(bytes.NewReader(b))
	var key, val string
	inKey, inVal := false, false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return m
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "plist", "dict", "array":
			case "key":
				inKey, key = true, ""
			case "true":
				if key != "" {
					m[key] = "true"
					key = ""
				}
			case "false":
				if key != "" {
					m[key] = "false"
					key = ""
				}
			default:
				if key != "" && !inKey {
					inVal, val = true, ""
				}
			}
		case xml.CharData:
			if inKey {
				key += string(t)
			} else if inVal {
				val += string(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "key":
				inKey = false
				key = strings.TrimSpace(key)
			case "dict", "plist", "array":
				inVal = false
			default:
				if inVal && key != "" {
					m[key] = strings.TrimSpace(val)
					inVal, key = false, ""
				}
			}
		}
	}
	return m
}

// diskInfoFromPlist 把 plist 字典翻成 diskInfo，字段名兼容不同 macOS 版本。
func diskInfoFromPlist(m map[string]string) diskInfo {
	var di diskInfo
	di.Node = firstNonEmpty(m["DeviceNode"], m["DeviceIdentifier"])
	di.Model = firstNonEmpty(m["MediaName"], m["DeviceModel"], m["Model"])
	di.Serial = firstNonEmpty(m["MediaSerialNumber"], m["DeviceSerialNumber"], m["SerialNumber"])
	for _, k := range []string{"TotalSize", "DiskSize", "SizeBytes"} {
		if n, err := strconv.ParseInt(strings.TrimSpace(m[k]), 10, 64); err == nil && n > 0 {
			di.Size = n
			break
		}
	}
	if di.Size == 0 {
		if mm := bytesRe.FindStringSubmatch(m["Size"]); mm != nil {
			if n, err := strconv.ParseInt(mm[1], 10, 64); err == nil {
				di.Size = n
			}
		}
	}
	di.Ejectable = m["Ejectable"] == "true" || m["Ejectable"] == "Yes"
	di.Internal = m["Internal"] == "true" || m["Internal"] == "Yes"
	di.Whole = m["Whole"] == "true" || m["Whole"] == "Yes"
	return di
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
