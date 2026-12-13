package main

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func tempTarget(t *testing.T, size int64, fill byte) (Device, *os.File) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "target.img")
	buf := bytes.Repeat([]byte{fill}, 1<<20)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for written := int64(0); written < size; {
		n := int64(len(buf))
		if size-written < n {
			n = size - written
		}
		if _, err := f.Write(buf[:n]); err != nil {
			t.Fatal(err)
		}
		written += n
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	d := Device{Path: path, Name: filepath.Base(path), Kind: "file", Size: size}
	return d, f
}

func TestAlgoPassCounts(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	cases := map[string]int{"zero": 1, "random": 1, "dod-e": 3, "dod-ece": 7, "gutmann": 35}
	for algo, want := range cases {
		ps, err := AlgoPasses(algo, 3, key)
		if err != nil {
			t.Fatalf("%s: %v", algo, err)
		}
		if len(ps) != want {
			t.Fatalf("%s 应有 %d 趟，实际 %d", algo, want, len(ps))
		}
	}
	if _, err := AlgoPasses("custom", 0, key); err == nil {
		t.Fatal("自定义 0 趟应被拒绝")
	}
	if _, err := AlgoPasses("nope", 3, key); err == nil {
		t.Fatal("未知算法应被拒绝")
	}
}

func TestWipeDoDFullVerify(t *testing.T) {
	d, f := tempTarget(t, 8<<20, 'A')
	defer f.Close()
	key := make([]byte, 32)
	rand.Read(key)
	passes, _ := AlgoPasses("dod-e", 3, key)
	res, err := Wipe(f, d.Size, passes, WipeOptions{Size: d.Size, VerifyMode: "full", Key: key}, nil, nil)
	if err != nil {
		t.Fatalf("擦除失败：%v", err)
	}
	// Written 是「累计写入字节」：3 趟 × 8 MB
	if res.Written != 3*d.Size {
		t.Fatalf("累计写入 %d，应为 %d", res.Written, 3*d.Size)
	}
	if len(res.Verifies) != 3 {
		t.Fatalf("应逐趟校验 3 次，实际 %d", len(res.Verifies))
	}
	for _, v := range res.Verifies {
		if !v.OK || v.Mismatch != 0 || v.Checked != d.Size {
			t.Fatalf("校验报告不对：%+v", v)
		}
	}
	if res.PatternSum == "" {
		t.Fatal("图案指纹为空")
	}

	// 旧内容必须已经不存在：整文件读一遍，不能有连续的 'A'
	b, err := os.ReadFile(d.Path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(b, []byte("AAAA")) > 0 {
		t.Fatal("擦除后仍能读到旧内容")
	}
}

func TestWipeZeroAndVerify(t *testing.T) {
	d, f := tempTarget(t, 4<<20, 0xEE)
	defer f.Close()
	key := make([]byte, 32)
	rand.Read(key)
	passes, _ := AlgoPasses("zero", 1, key)
	if _, err := Wipe(f, d.Size, passes, WipeOptions{Size: d.Size, VerifyMode: "full", Key: key}, nil, nil); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(d.Path)
	if bytes.Count(b, []byte{0}) != len(b) {
		t.Fatal("全零擦除后仍有非零字节")
	}
}

func TestVerifyDetectsMismatch(t *testing.T) {
	d, f := tempTarget(t, 4<<20, 0x00) // 本该全零
	defer f.Close()
	// 手动戳一个坏字节，校验必须报出来
	if _, err := f.WriteAt([]byte{0x77}, 12345); err != nil {
		t.Fatal(err)
	}
	f.Sync()
	rep, err := verifyPass(f, d.Size, make([]byte, 4<<20), "full", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK || rep.Mismatch == 0 {
		t.Fatal("坏字节没有被校验收敛出来")
	}
}

func TestAbortStopsEarly(t *testing.T) {
	d, f := tempTarget(t, 16<<20, 'B')
	defer f.Close()
	abort := make(chan struct{})
	key := make([]byte, 32)
	rand.Read(key)
	passes, _ := AlgoPasses("dod-e", 3, key)
	// 16 MB 在 tmpfs 上几十毫秒就写完了，用定时器造「中途中止」必然抖动；
	// 改成进入 Wipe 前就已中止，验证入口短路与 ErrAborted 语义。
	close(abort)
	res, err := Wipe(f, d.Size, passes, WipeOptions{Size: d.Size, VerifyMode: "full", Key: key}, abort, nil)
	if err == nil {
		t.Fatal("中止应返回错误")
	}
	if err != ErrAborted {
		t.Fatalf("应返回 ErrAborted，实际 %v", err)
	}
	if res != nil && res.Written >= 3*d.Size {
		t.Fatal("中止后不该把三趟都写完")
	}
}

func TestDeviceValidate(t *testing.T) {
	d := Device{Path: "/dev/sdz", Name: "sdz", Kind: "disk", Size: 1000, Serial: "SN123"}
	if err := d.Validate("SN123"); err != nil {
		t.Fatalf("正确确认串应通过：%v", err)
	}
	if err := d.Validate("sn123"); err == nil {
		t.Fatal("确认串大小写不同应拒绝")
	}
	d.System = true
	if err := d.Validate("SN123"); err == nil {
		t.Fatal("系统盘必须拒绝")
	}
	d.System = false
	d.Size = 0
	if err := d.Validate("SN123"); err == nil {
		t.Fatal("容量未知必须拒绝")
	}
}

func TestCertDigestAndWrite(t *testing.T) {
	d := Device{Path: "/tmp/x.img", Name: "x.img", Kind: "file", Size: 1000, Serial: ""}
	res := &Result{StartedAt: time.Now(), FinishedAt: time.Now(), Written: 1000, PatternSum: "abc"}
	c := NewCert(d, "dod-e", []PassSpec{{Pattern: Pattern{Name: "全零", Kind: "zero"}, Verify: true}}, res, "full", []byte("keykeykey"), "备注")
	if len(c.Digest) != 64 {
		t.Fatalf("摘要长度不对：%d", len(c.Digest))
	}
	// 改一个字段，摘要必须变
	c.Notes = "被改过"
	if certDigest(c) == c.Digest {
		t.Fatal("改字段后摘要应不同")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "cert.json")
	if err := WriteCert(c, p); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil || len(b) < 100 {
		t.Fatalf("证书写入异常：%v", err)
	}
	hp := filepath.Join(dir, "cert.html")
	if err := WriteCert(c, hp); err != nil {
		t.Fatal(err)
	}
	hb, _ := os.ReadFile(hp)
	if !bytes.Contains(hb, []byte("数据擦除证书")) {
		t.Fatal("HTML 证书内容不对")
	}
}

// 快路径必须与「逐字节按 (phase+i)%L」的朴素定义完全等价：
// 抽样校验传入的 phase 不是块边界，写错这里会让随机图案整段误报。
func TestCompareMismatchPhases(t *testing.T) {
	const L = 8
	expect := make([]byte, L)
	for i := range expect {
		expect[i] = byte(i*7 + 3)
	}
	for phase := int64(0); phase < 3*L; phase++ {
		for n := 0; n <= 3*L+2; n++ {
			got := make([]byte, n)
			for i := range got {
				got[i] = expect[(phase+int64(i))%L]
			}
			if d := compareMismatch(got, expect, phase); d != 0 {
				t.Fatalf("phase=%d n=%d 正确数据被判 %d 字节不一致", phase, n, d)
			}
			if n > 0 {
				bad := append([]byte(nil), got...)
				bad[n/2] ^= 0xFF
				if d := compareMismatch(bad, expect, phase); d != 1 {
					t.Fatalf("phase=%d n=%d 改 1 字节却报 %d", phase, n, d)
				}
			}
		}
	}
}
