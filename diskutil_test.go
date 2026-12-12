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
