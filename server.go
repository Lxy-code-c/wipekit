package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ---------------- 擦除任务 ----------------

type Job struct {
	mu       sync.Mutex
	active   bool
	dev      Device
	algo     string
	passes   int
	verify   string
	progress Progress
	logs     []string
	cert     *Cert
	certPath string
	force    bool
	err      string
	abort    chan struct{}
	started  time.Time
}

var (
	jobMu sync.Mutex
	job   = &Job{}
)

// currentJob 取当前任务指针；所有读 job 的地方都走它，避免与 startJob 的
// `job = j` 并发读写同一个变量（-race 下这是明确的数据竞争）。
func currentJob() *Job {
	jobMu.Lock()
	defer jobMu.Unlock()
	return job
}

func (j *Job) snapshot() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	m := map[string]any{
		"active": j.active, "progress": j.progress,
		"logs": append([]string(nil), j.logs...), "error": j.err,
		"target": j.dev, "algo": j.algo, "verify": j.verify,
	}
	if j.cert != nil {
		m["cert"] = j.cert
	}
	if j.certPath != "" {
		m["cert_path"] = j.certPath
	}
	return m
}

func (j *Job) logf(format string, a ...any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
	j.logs = append(j.logs, line)
	if len(j.logs) > 200 {
		j.logs = j.logs[len(j.logs)-200:]
	}
}

func startJob(d Device, algo string, custom int, verify string, certPath, notes string, force bool) error {
	jobMu.Lock()
	defer jobMu.Unlock()
	if job.active {
		return fmt.Errorf("已经有一个擦除任务在跑，先等它结束或中止")
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	passes, err := AlgoPasses(algo, custom, key)
	if err != nil {
		return err
	}
	if err := CheckVerifyMode(verify); err != nil {
		return err
	}
	j := &Job{active: true, dev: d, algo: algo, passes: len(passes), verify: verify,
		force: force, abort: make(chan struct{}), started: time.Now()}
	job = j
	j.logf("任务开始：%s · %s · %d 趟 · 校验 %s", d.Describe(), algo, len(passes), verify)

	go func() {
		defer func() {
			if r := recover(); r != nil {
				j.mu.Lock()
				j.err = fmt.Sprintf("内部错误：%v", r)
				j.active = false
				j.mu.Unlock()
			}
		}()
		j.mu.Lock()
		dev := j.dev
		j.mu.Unlock()
		// OpenTarget 会回填真实容量：在局部副本上做，最后再在锁里写回，
		// 否则 /api/job 的 snapshot 会与这里的写入撞上（数据竞争）
		f, err := OpenTarget(&dev, force)
		if err != nil {
			j.fail(err)
			return
		}
		defer func() { f.Close(); releaseHeldVolumes() }()
		j.mu.Lock()
		j.dev.Size = dev.Size
		j.mu.Unlock()
		j.logf("目标已打开，容量 %s", human(dev.Size))

		res, err := Wipe(f, dev.Size, passes, WipeOptions{Size: dev.Size, VerifyMode: verify, Key: key}, j.abort, func(p Progress) {
			j.mu.Lock()
			j.progress = p
			j.mu.Unlock()
		})
		// 不管跑完、被中止还是中途失败，都留一份如实记录：以前中止/失败
		// 直接 return，界面上没有任何凭据，等于把"写过多少"抹掉了
		j.mu.Lock()
		dev = j.dev
		j.mu.Unlock()
		writeCert := func(status, emsg string) {
			cert := NewCert(dev, algo, passes, res, verify, key, notes)
			cert.Status = status
			cert.Error = emsg
			cert.Seal()
			path := certPath
			if path == "" {
				path = DefaultCertPath(dev)
			}
			if werr := WriteCert(cert, path); werr != nil {
				j.logf("证书写入失败：%v", werr)
			} else {
				j.logf("证书已写出：%s（状态 %s）", path, status)
			}
			j.mu.Lock()
			j.cert = &cert
			j.certPath = path
			j.mu.Unlock()
		}
		if err != nil {
			if errors.Is(err, ErrAborted) {
				writeCert("aborted", "")
				j.logf("已被用户中止（已写入的部分保持覆盖状态）")
				InvalidateDeviceCache()
				j.mu.Lock()
				j.active = false
				j.err = "已中止"
				j.progress.Phase = "aborted"
				j.progress.Msg = "已中止"
				j.mu.Unlock()
				return
			}
			if res != nil {
				writeCert("failed", err.Error())
			}
			InvalidateDeviceCache()
			j.fail(err)
			return
		}
		writeCert("completed", "")
		InvalidateDeviceCache()
		j.mu.Lock()
		j.active = false
		// 完成时全局进度必须是 100%：以前写的是 size，N 趟时只显示 1/N
		j.progress = Progress{Phase: "done", Pass: len(passes), Passes: len(passes),
			Done: dev.Size * int64(len(passes)), PassDone: dev.Size,
			Total: dev.Size, TotalAll: dev.Size * int64(len(passes)), Msg: "完成"}
		j.mu.Unlock()
	}()
	return nil
}

func (j *Job) fail(err error) {
	j.mu.Lock()
	j.err = err.Error()
	j.active = false
	j.progress.Phase = "error"
	j.progress.Msg = err.Error()
	j.mu.Unlock()
	j.logf("失败：%v", err)
}

func abortJob() bool {
	jobMu.Lock()
	defer jobMu.Unlock()
	if !job.active {
		return false
	}
	select {
	case <-job.abort:
	default:
		close(job.abort)
	}
	return true
}

// ---------------- HTTP 服务 ----------------

// serveSecret 是本次进程的一次性口令：页面注入，所有改状态的请求必须带上。
// 目的不是防本机用户，而是防「恶意网页把浏览器变成遥控器」——DNS rebinding 能把
// 127.0.0.1 解析成攻击者域，仅靠监听本机地址挡不住读响应，但 Host 与口令能。
var serveSecret string

func newServeSecret() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func hostOK(r *http.Request) bool {
	h := r.Host
	if i := strings.LastIndex(h, ":"); i > 0 {
		h = h[:i]
	}
	return h == "127.0.0.1" || h == "localhost" || h == "[::1]"
}

func serve(port int, openBrowser bool) error {
	serveSecret = newServeSecret()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Write([]byte(strings.Replace(uiHTML, "__WK_TOKEN__", serveSecret, 1)))
	})
	mux.HandleFunc("/api/devices", func(w http.ResponseWriter, r *http.Request) {
		devs, err := ListDevices()
		writeJSON(w, map[string]any{"ok": err == nil, "devices": devs, "error": errStr(err)})
	})
	mux.HandleFunc("/api/plan", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Path string `json:"path"`
			Algo string `json:"algo"`
			Pass int    `json:"passes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		d, err := resolveTarget(req.Path)
		if err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		key := make([]byte, 32)
		_, _ = rand.Read(key)
		passes, err := AlgoPasses(req.Algo, req.Pass, key)
		if err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		var names []string
		for _, p := range passes {
			names = append(names, p.Name)
		}
		writeJSON(w, map[string]any{"ok": true, "device": d, "confirm": d.ConfirmToken(),
			"passes": names, "estimate_sec": estimate(d.Size, len(passes)), "system": d.System})
	})
	mux.HandleFunc("/api/start", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "只接受 POST", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Path    string `json:"path"`
			Confirm string `json:"confirm"`
			Algo    string `json:"algo"`
			Passes  int    `json:"passes"`
			Verify  string `json:"verify"`
			Notes   string `json:"notes"`
			Force   bool   `json:"force"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		d, err := resolveTarget(req.Path)
		if err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if err := CheckVerifyMode(req.Verify); err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if err := guardTarget(d, req.Force); err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if err := d.Validate(req.Confirm); err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if err := startJob(d, req.Algo, req.Passes, req.Verify, "", req.Notes, req.Force); err != nil {
			writeJSON(w, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	})
	mux.HandleFunc("/api/job", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, currentJob().snapshot())
	})
	mux.HandleFunc("/api/abort", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "只接受 POST", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, map[string]any{"ok": abortJob()})
	})
	mux.HandleFunc("/api/cert", func(w http.ResponseWriter, r *http.Request) {
		j := currentJob()
		j.mu.Lock()
		c := j.cert
		path := j.certPath
		j.mu.Unlock()
		if c == nil {
			http.Error(w, "还没有证书", http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("format") == "html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_ = certTmpl.Execute(w, *c)
			return
		}
		if r.URL.Query().Get("download") == "1" {
			// 文件名可能是中文（目标名 → 证书名）：按 RFC 5987 编码，
			// 别用 %q 直接塞进头里（那会变成 \u 转义，浏览器认不出）
			base := filepathBase(path)
			w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(base))
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		b, _ := json.MarshalIndent(c, "", "  ")
		w.Write(b)
	})
	mux.HandleFunc("/api/quit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "只接受 POST", http.StatusMethodNotAllowed)
			return
		}
		if currentJob().snapshot()["active"] == true {
			// 擦到一半退进程只会留下一个半覆盖、没证书的盘
			http.Error(w, "正在擦除，先中止并等证书写出再退出", http.StatusConflict)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
		go func() { time.Sleep(300 * time.Millisecond); os.Exit(0) }()
	})

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		// 端口被占：换一个随机的，仍然只绑本机
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
	}
	addr := fmt.Sprintf("http://%s/", ln.Addr().String())
	fmt.Printf("WipeKit 数据擦除系统 v%s\n界面：%s\n只监听本机；关掉这个窗口即结束。\n", appVersion, addr)
	if openBrowser {
		openURL(addr)
	}
	srv := &http.Server{Handler: guardHandler(mux), ReadHeaderTimeout: 10 * time.Second}
	return srv.Serve(ln)
}

// guardHandler 是所有接口的统一门：只认本机 Host，改状态的请求必须带本次会话口令。
func guardHandler(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hostOK(r) {
			http.Error(w, "只接受本机访问", http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			// 读取类接口以前完全不设防：别的网页/本机进程能把 /api/job、/api/cert
			// 直接 GET 走。现在改成"口令要么在头里，要么在查询串里"——下载链接
			// 没法带自定义头，所以只能允许查询串这一条路。
			tok := r.Header.Get("X-WipeKit-Token")
			if tok == "" {
				tok = r.URL.Query().Get("tk")
			}
			if subtle.ConstantTimeCompare([]byte(tok), []byte(serveSecret)) != 1 {
				http.Error(w, "缺少本次会话口令（请从界面操作，不要从别的网页调用）", http.StatusForbidden)
				return
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
					http.Error(w, "只接受 JSON 请求", http.StatusUnsupportedMediaType)
					return
				}
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	b, _ := json.Marshal(v)
	w.Write(b)
}

func filepathBase(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// estimate 粗估时长：按 120 MB/s 顺序写 + 校验读取，仅用于界面提示。
func estimate(size int64, passes int) float64 {
	bw := 120.0 * 1024 * 1024
	// 每趟写 1 次 + 校验读 1 次（DoD 类都带校验）
	return float64(size) / bw * float64(passes) * 2
}

// resolveTarget 解析用户给的目标：先看枚举出来的设备，再看文件。
func resolveTarget(path string) (Device, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return Device{}, fmt.Errorf("请先选择目标")
	}
	d, err := findDevice(path)
	if err != nil {
		return Device{}, err
	}
	// 系统盘标记在枚举阶段就定了；文件目标永远不是系统盘
	return d, nil
}

// guardTarget 拒绝系统盘、拒绝未挂载的裸设备被误当文件、拒绝当前目录里的怪路径。
func guardTarget(d Device, force bool) error {
	if d.System {
		return fmt.Errorf("这是系统盘：擦掉它等于把本机系统一起擦掉。程序不会做这件事，也不提供 force 开关")
	}
	if d.Kind == "file" && !force {
		if strings.HasSuffix(strings.ToLower(d.Path), ".dmg") {
			return fmt.Errorf("这是磁盘镜像（.dmg）：确认你要擦的是镜像文件本身，加 --force 才会继续")
		}
	}
	if runtime.GOOS == "linux" && d.Kind != "file" {
		if mps := mountPointsOf(d.Path); len(mps) > 0 && !force {
			return fmt.Errorf("目标还挂着（%s）：先 umount 再擦，或加 --force 明确接受", strings.Join(mps, "、"))
		}
	}
	return nil
}

var _ = flag.String
