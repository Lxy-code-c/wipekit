package main

import "testing"

func TestParseDiskutilInfo(t *testing.T) {
	out := `   Device Node:               /dev/disk4
   Whole:                     Yes
   Part of Whole:             disk4
   Device / Media Name:       SanDisk Extreme 55AE

   Volume Name:               Not applicable (no file system)
   Media Type:                Generic
   Protocol:                  USB

   Disk Size:                 31.0 GB (31029460992 Bytes) (exactly 60604338 512-Byte-Units)
   Device Block Size:         512 Bytes

   Ejectable:                 Yes
   Internal:                  No
`
	di := parseDiskutilInfo(out)
	if di.Node != "/dev/disk4" || di.Model != "SanDisk Extreme 55AE" {
		t.Fatalf("节点/型号解析错：%+v", di)
	}
	if di.Size != 31029460992 {
		t.Fatalf("容量解析错：%d", di.Size)
	}
	if !di.Ejectable || di.Internal || !di.Whole {
		t.Fatalf("可移动/内置/整盘解析错：%+v", di)
	}
	if di.Serial != "" {
		t.Logf("这张样例没有序列号，空的才对：%+v", di)
	}
}

func TestParseDiskutilPlist(t *testing.T) {
	sample := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
 <key>DeviceNode</key><string>/dev/disk4</string>
 <key>MediaName</key><string>Sabrent Media</string>
 <key>MediaSerialNumber</key><string>ABC123XYZ</string>
 <key>TotalSize</key><integer>500277790720</integer>
 <key>Ejectable</key><false/>
 <key>Internal</key><false/>
 <key>Whole</key><true/>
</dict></plist>`
	m := parseDiskutilPlist([]byte(sample))
	if m["DeviceNode"] != "/dev/disk4" || m["Ejectable"] != "false" || m["Whole"] != "true" {
		t.Fatalf("plist 解析不对：%+v", m)
	}
	di := diskInfoFromPlist(m)
	if di.Size != 500277790720 || di.Node != "/dev/disk4" || di.Model != "Sabrent Media" ||
		di.Serial != "ABC123XYZ" || !di.Whole || di.Ejectable || di.Internal {
		t.Fatalf("字段映射不对：%+v", di)
	}
}

func TestParseDiskutilPlistRootVolume(t *testing.T) {
	// 根卷：ParentWholeDisk 给出所在整盘，用来挡系统盘
	sample := `<plist version="1.0"><dict>
 <key>DeviceNode</key><string>/dev/disk3s1s1</string>
 <key>ParentWholeDisk</key><string>disk3</string>
 <key>Whole</key><false/>
 <key>Internal</key><true/>
</dict></plist>`
	m := parseDiskutilPlist([]byte(sample))
	if m["ParentWholeDisk"] != "disk3" || m["Whole"] != "false" {
		t.Fatalf("根卷 plist 解析不对：%+v", m)
	}
}
