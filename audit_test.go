package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// 抽样校验必须按被读区间的绝对偏移对齐图案相位。
// 旧实现从相位 0 开始比对，随机图案抽样必然"发现"一堆不一致。
func TestSampleVerifyPhaseAlign(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "r.bin")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	size := int64(3 << 20)
	key := make([]byte, 32)
	buf, err := fillBuffer(Pattern{Kind: "random"}, chunkSize, key, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writePass(f, size, buf, nil, nil); err != nil {
		t.Fatal(err)
	}
	f.Close()
	f2, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()
	rep, err := verifyPass(f2, size, buf, "sample", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK {
		t.Fatalf("随机图案抽样校验误报：%d 字节不一致（相位没对齐）", rep.Mismatch)
	}
	// 真正戳坏一个字节，抽样点未必覆盖所有位置——这里只验证全量模式能抓到
	f3, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f3.WriteAt([]byte{buf[0] ^ 0xFF}, size/2); err != nil {
		t.Fatal(err)
	}
	f3.Close()
	f4, _ := os.Open(p)
	defer f4.Close()
	rep2, err := verifyPass(f4, size, buf, "full", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep2.OK || rep2.Mismatch == 0 {
		t.Fatal("全量校验没抓到被改写的字节")
	}
}

// 单趟算法（zero/random）也要落一条校验记录，否则证书里"验证"一栏是空的。
func TestSinglePassGetsVerified(t *testing.T) {
	for _, algo := range []string{"zero", "random"} {
		dir := t.TempDir()
		p := filepath.Join(dir, "s.bin")
		f, _ := os.Create(p)
		key := make([]byte, 32)
		specs, err := AlgoPasses(algo, 0, key)
		if err != nil {
			t.Fatal(err)
		}
		if !specs[0].Verify {
			t.Fatalf("%s 趟没有标记校验", algo)
		}
		res, err := Wipe(f, int64(len(key)), specs, WipeOptions{VerifyMode: "full", Key: key}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Verifies) != 1 || !res.Verifies[0].OK {
			t.Fatalf("%s 校验记录不对：%+v", algo, res.Verifies)
		}
		f.Close()
	}
}

func TestCheckVerifyMode(t *testing.T) {
	for _, ok := range []string{"", "full", "sample", "off"} {
		if err := CheckVerifyMode(ok); err != nil {
			t.Fatalf("%q 应被接受：%v", ok, err)
		}
	}
	for _, bad := range []string{"FULL", "none", "fast"} {
		if err := CheckVerifyMode(bad); err == nil {
			t.Fatalf("%q 应被拒绝", bad)
		}
	}
}

func TestSameDiskPrefix(t *testing.T) {
	cases := []struct {
		src, dev string
		want     bool
	}{
		{"/dev/sda3", "/dev/sda", true},
		{"/dev/sda", "/dev/sda", true},
		{"/dev/nvme0n1p2", "/dev/nvme0n1", true},
		{"/dev/nvme0n10", "/dev/nvme0n1", false}, // 少挡=可能擦掉挂着 /home 的盘
		{"/dev/sdab", "/dev/sda", false},
		{"/dev/sda1", "/dev/sdb", false},
		{"", "/dev/sda", false},
		{"/dev/mapper/x", "/dev/sda", false},
	}
	for _, c := range cases {
		if got := sameDisk(c.src, c.dev); got != c.want {
			t.Fatalf("sameDisk(%q,%q)=%v want %v", c.src, c.dev, got, c.want)
		}
	}
}

// 非本机 Host（DNS rebinding）与缺口令的 POST 都必须被门挡掉。
func TestGuardRejectsRebindAndNoToken(t *testing.T) {
	serveSecret = "s3cret"
	mux := http.NewServeMux()
	mux.HandleFunc("/api/boom", func(w http.ResponseWriter, r *http.Request) {
		t.Error("被挡住的请求竟然进到了业务处理")
		w.Write([]byte("{}"))
	})
	h := guardHandler(mux)

	req := httptest.NewRequest("POST", "http://127.0.0.1:8787/api/boom", bytes.NewReader([]byte(`{}`)))
	req.Host = "evil.example.com"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-WipeKit-Token", "s3cret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("rebinding 请求应 403，得到 %d", w.Code)
	}

	req = httptest.NewRequest("POST", "http://127.0.0.1:8787/api/boom", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("无口令 POST 应 403，得到 %d", w.Code)
	}

	req = httptest.NewRequest("POST", "http://127.0.0.1:8787/api/boom", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("X-WipeKit-Token", "s3cret")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("非 JSON 应 415，得到 %d", w.Code)
	}
}

// 非 4 MB 整倍数的大小（含 1 字节、扇区边界、块边界 +1）都要能写满、校验通过。
func TestOddSizes(t *testing.T) {
	key := make([]byte, 32)
	for _, size := range []int64{1, 511, 4095, 4096, 4097, chunkSize + 1, chunkSize*2 + 3} {
		p := filepath.Join(t.TempDir(), "f.bin")
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		specs, _ := AlgoPasses("random", 0, key)
		res, err := Wipe(f, size, specs, WipeOptions{VerifyMode: "full", Key: key}, nil, nil)
		if err != nil {
			t.Fatalf("size=%d: %v", size, err)
		}
		if res.Written != size || len(res.Verifies) != 1 || !res.Verifies[0].OK || res.Verifies[0].Checked != size {
			t.Fatalf("size=%d 结果不对：written=%d %+v", size, res.Written, res.Verifies)
		}
		f.Close()
		fi, _ := os.Stat(p)
		if fi.Size() != size {
			t.Fatalf("size=%d 被写成了 %d", size, fi.Size())
		}
	}
}

// 中途中止：writePass 必须如实返回已写字节，已写那段必须真的是覆盖后的图案。
func TestAbortLeavesOverwrittenPrefix(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.bin")
	f, _ := os.Create(p)
	defer f.Close()
	size := int64(16 << 20)
	key := make([]byte, 32)
	buf, err := fillBuffer(Pattern{Kind: "zero"}, chunkSize, key, 0)
	if err != nil {
		t.Fatal(err)
	}
	abort := make(chan struct{})
	var once sync.Once
	n, werr := writePass(f, size, buf, func(w int64) {
		if w >= size/2 {
			once.Do(func() { close(abort) })
		}
	}, abort)
	if !errors.Is(werr, ErrAborted) {
		t.Fatalf("应中止，得到 %v", werr)
	}
	if n <= 0 || n >= size {
		t.Fatalf("已写字节应是 0<n<size，得到 %d", n)
	}
	if n%chunkSize != 0 && n != size {
		t.Fatalf("中止点应落在块边界，得到 %d", n)
	}
	f.Close()
	b, _ := os.ReadFile(p)
	for i := int64(0); i < n; i++ {
		if b[i] != 0 {
			t.Fatalf("已写部分第 %d 字节不是全零", i)
		}
	}
}

// Wipe 在写入中途被中止时，Result.Written 必须反映真实已写量（证书不能写 0）。
func TestWipeAbortedWrittenReported(t *testing.T) {
	p := filepath.Join(t.TempDir(), "b.bin")
	f, _ := os.Create(p)
	defer f.Close()
	size := int64(8 << 20)
	key := make([]byte, 32)
	specs, _ := AlgoPasses("zero", 0, key)
	abort := make(chan struct{})
	var once sync.Once
	res, err := Wipe(f, size, specs, WipeOptions{VerifyMode: "off", Key: key}, abort, func(pg Progress) {
		if pg.Phase == "write" && pg.PassDone >= size/2 {
			once.Do(func() { close(abort) })
		}
	})
	if err != nil && !errors.Is(err, ErrAborted) {
		t.Fatalf("意外错误：%v", err)
	}
	if res.Written <= 0 {
		t.Fatalf("中止后 Written 不应为 0（进度回调已到 %d）", res.Written)
	}
}

// 证书：写进不存在的子目录、复核通过、改一个字段复核失败。
func TestCertAtomicAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "cert.json")
	d := Device{Path: "/dev/fake", Name: "fake", Kind: "disk", Size: 100, Serial: "SN-1"}
	key := make([]byte, 32)
	specs, _ := AlgoPasses("zero", 0, key)
	res := &Result{Passes: specs, Written: 100, StartedAt: time.Now(), FinishedAt: time.Now(), PatternSum: "abcd"}
	c := NewCert(d, "zero", specs, res, "full", key, "工单 <script>x</script>")
	if err := WriteCert(c, path); err != nil {
		t.Fatalf("写入子目录失败：%v", err)
	}
	if ok, _, _, err := CheckCert(path); err != nil || !ok {
		t.Fatalf("刚写的证书复核应通过：ok=%v err=%v", ok, err)
	}
	// 改一个字段
	var m map[string]any
	b, _ := os.ReadFile(path)
	json.Unmarshal(b, &m)
	m["notes"] = "改过了"
	nb, _ := json.MarshalIndent(m, "", "  ")
	os.WriteFile(path, nb, 0o644)
	if ok, _, _, _ := CheckCert(path); ok {
		t.Fatal("改过字段的证书居然复核通过了")
	}
	// HTML 证书里的备注必须转义，不能被当成标签
	hp := filepath.Join(dir, "c.html")
	c2 := NewCert(d, "zero", specs, res, "full", key, "<script>alert(1)</script>")
	if err := WriteCert(c2, hp); err != nil {
		t.Fatal(err)
	}
	hb, _ := os.ReadFile(hp)
	if bytes.Contains(hb, []byte("<script>alert(1)</script>")) {
		t.Fatal("HTML 证书里备注没有转义")
	}
	if !bytes.Contains(hb, []byte("&lt;script&gt;")) {
		t.Fatal("HTML 证书转义形式不对")
	}
}
