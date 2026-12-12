package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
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
	if err := writePass(f, size, buf, nil, nil); err != nil {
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
