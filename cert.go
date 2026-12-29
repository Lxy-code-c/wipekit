package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const appVersion = "1.0.6"

// Cert 是擦除记录。它只陈述「本程序在这台机器上对这些字节做了什么」，
// 不替任何标准背书：设备是否真的物理销毁旧数据，最终取决于介质与固件。
type Cert struct {
	Schema string `json:"schema"`
	// Status: completed / aborted / failed —— 中途停下也必须留一份如实记录
	Status       string         `json:"status"`
	Error        string         `json:"error,omitempty"`
	Tool         string         `json:"tool"`
	Version      string         `json:"version"`
	GeneratedAt  time.Time      `json:"generated_at"`
	Operator     string         `json:"operator,omitempty"`
	Notes        string         `json:"notes,omitempty"`
	Target       Device         `json:"target"`
	Algo         string         `json:"algo"`
	Passes       []string       `json:"passes"`
	PatternSum   string         `json:"pattern_fingerprint"`
	VerifyMode   string         `json:"verify_mode"`
	Written      int64          `json:"written_bytes"`
	StartedAt    time.Time      `json:"started_at"`
	FinishedAt   time.Time      `json:"finished_at"`
	DurationSec  float64        `json:"duration_sec"`
	Verifies     []VerifyReport `json:"verifies"`
	Host         HostInfo       `json:"host"`
	RandomKeySum string         `json:"random_key_fingerprint"`
	Digest       string         `json:"digest"`
}

type HostInfo struct {
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Hostname string `json:"hostname"`
}

func NewCert(d Device, algo string, passes []PassSpec, res *Result, verifyMode string, key []byte, notes string) Cert {
	host, _ := os.Hostname()
	op := ""
	if u, err := user.Current(); err == nil {
		op = u.Username
	}
	var pnames []string
	for _, p := range passes {
		pnames = append(pnames, p.Name)
	}
	c := Cert{
		Schema: "wipekit.cert/v1", Status: "completed", Tool: "WipeKit 数据擦除系统", Version: appVersion,
		GeneratedAt: time.Now(), Operator: op, Notes: notes,
		Target: d, Algo: algo, Passes: pnames, PatternSum: res.PatternSum,
		VerifyMode: verifyMode, Written: res.Written,
		StartedAt: res.StartedAt, FinishedAt: res.FinishedAt,
		DurationSec: res.FinishedAt.Sub(res.StartedAt).Seconds(),
		Verifies:    res.Verifies,
		Host:        HostInfo{OS: runtime.GOOS, Arch: runtime.GOARCH, Hostname: host},
	}
	if len(key) > 0 {
		sum := sha256.Sum256(key)
		// 只放指纹：密钥本身不进证书，否则"随机"图案可以被复现
		c.RandomKeySum = hex.EncodeToString(sum[:])[:16]
	}
	c.Seal()
	return c
}

// Seal 重算摘要。改了 Status/Error 之后必须再封一次，否则证书里的摘要
// 还是「完成」状态时的，cert --check 会直接判不一致。
func (c *Cert) Seal() { c.Digest = certDigest(*c) }

// certDigest 对证书正文做摘要，手改字段会对不上。
func certDigest(c Cert) string {
	c.Digest = ""
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// WriteCert 先写临时文件再改名：中途断电/崩溃不会留下一个半截证书。
func WriteCert(c Cert, path string) error {
	if path == "" {
		return nil
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("创建证书目录失败：%w", err)
		}
	}
	tmp := path + ".tmp"
	if strings.HasSuffix(strings.ToLower(path), ".html") {
		f, err := os.Create(tmp)
		if err != nil {
			return err
		}
		if err := certTmpl.Execute(f, c); err != nil {
			f.Close()
			os.Remove(tmp)
			return err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			os.Remove(tmp)
			return err
		}
		if err := f.Close(); err != nil {
			os.Remove(tmp)
			return err
		}
		return os.Rename(tmp, path)
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// LoadCert 读一份 JSON 证书（不校验摘要，校验用 CheckCert）。
func LoadCert(path string) (Cert, error) {
	var c Cert
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("不是有效的 JSON 证书：%w", err)
	}
	if c.Schema != "wipekit.cert/v1" {
		return c, fmt.Errorf("证书 schema 不是 wipekit.cert/v1（读到 %q）", c.Schema)
	}
	return c, nil
}

// CheckCert 复核 JSON 证书：重算摘要，任何字段被改过都会对不上。
func CheckCert(path string) (ok bool, want, got string, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return false, "", "", err
	}
	var c Cert
	if err := json.Unmarshal(b, &c); err != nil {
		return false, "", "", fmt.Errorf("不是有效的 JSON 证书：%w", err)
	}
	if c.Schema != "wipekit.cert/v1" {
		return false, "", "", fmt.Errorf("证书 schema 不是 wipekit.cert/v1（读到 %q）", c.Schema)
	}
	want = certDigest(c)
	return want == c.Digest, want, c.Digest, nil
}

func DefaultCertPath(d Device) string {
	base := strings.NewReplacer("/", "_", "\\", "_", ":", "_").Replace(d.Name)
	if base == "" {
		base = "target"
	}
	return filepath.Join(certDir(), fmt.Sprintf("wipe-%s-%s.json", base, time.Now().Format("20060102-150405.000")))
}

// certDir 优先当前目录；不可写（比如双击运行在 Program Files 里）就退到家目录，
// 决不"擦完了却因为写不了证书而什么都不留"。
func certDir() string {
	cwd, err := os.Getwd()
	if err == nil && writableDir(cwd) {
		return cwd
	}
	home, herr := os.UserHomeDir()
	if herr == nil {
		d := filepath.Join(home, "WipeKit")
		if os.MkdirAll(d, 0o755) == nil {
			return d
		}
	}
	return "."
}

func writableDir(dir string) bool {
	f, err := os.CreateTemp(dir, ".wk-probe-*")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return true
}

var certTmpl = template.Must(template.New("cert").Funcs(template.FuncMap{
	"bytes": human,
	"t": func(x time.Time) string {
		if x.IsZero() {
			return "—"
		}
		return x.Format("2006-01-02 15:04:05")
	},
}).Parse(`<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>数据擦除证书 · {{.Target.Name}}</title>
<style>
 body{font:14px/1.6 -apple-system,"Segoe UI","Microsoft YaHei",sans-serif;color:#1b1f24;margin:40px auto;max-width:820px;padding:0 24px}
 h1{font-size:24px;margin:0 0 4px} .sub{color:#5b6673;margin-bottom:24px}
 table{width:100%;border-collapse:collapse;margin:14px 0 22px}
 td,th{border:1px solid #dfe3e8;padding:8px 10px;text-align:left;vertical-align:top}
 th{background:#f5f7fa;width:190px;font-weight:600}
 .ok{color:#0a7a4b;font-weight:600} .bad{color:#b3261e;font-weight:600}
 code{font:12px ui-monospace,Menlo,Consolas,monospace;word-break:break-all}
 .warn{background:#fff4e5;border:1px solid #f0b400;color:#7a4b00;padding:10px 12px;border-radius:8px;font-size:13px;margin:14px 0}
 .foot{margin-top:28px;padding-top:14px;border-top:1px solid #dfe3e8;color:#5b6673;font-size:12px}
</style></head><body>
<h1>数据擦除证书</h1>
<div class="sub">由 {{.Tool}} v{{.Version}} 生成 · {{t .GeneratedAt}} · 摘要 <code>{{.Digest}}</code></div>
{{if ne .Status "completed"}}
<div class="warn">本次擦除未完成：状态 {{if eq .Status "aborted"}}已中止{{else}}失败{{end}}{{if .Error}} · {{.Error}}{{end}}。下表是停下前真实写过的部分。</div>
{{end}}

<table>
 <tr><th>目标</th><td>{{.Target.Name}} <code>{{.Target.Path}}</code></td></tr>
 <tr><th>型号 / 序列号</th><td>{{.Target.Model}} / {{.Target.Serial}}</td></tr>
 <tr><th>容量</th><td>{{bytes .Target.Size}}（已写 {{bytes .Written}}）</td></tr>
 <tr><th>擦除方式</th><td>{{.Algo}} · 共 {{len .Passes}} 趟：{{range .Passes}}<code>{{.}}</code> {{end}}</td></tr>
 <tr><th>图案指纹</th><td><code>{{.PatternSum}}</code></td></tr>
 <tr><th>随机流密钥指纹</th><td><code>{{.RandomKeySum}}</code></td></tr>
 <tr><th>校验方式</th><td>{{.VerifyMode}}</td></tr>
 <tr><th>开始 / 结束</th><td>{{t .StartedAt}} → {{t .FinishedAt}}（{{printf "%.1f" .DurationSec}} 秒）</td></tr>
 <tr><th>操作者 / 主机</th><td>{{.Operator}} · {{.Host.Hostname}}（{{.Host.OS}}/{{.Host.Arch}}）</td></tr>
 {{if .Notes}}<tr><th>备注</th><td>{{.Notes}}</td></tr>{{end}}
</table>

<h2 style="font-size:16px">逐趟校验</h2>
<table>
 <tr><th style="width:60px">趟</th><th>图案</th><th>方式</th><th>读取</th><th>不一致</th><th>结果</th></tr>
 {{range .Verifies}}
 <tr><td>{{.Pass}}</td><td>{{.PassName}}</td><td>{{.Mode}}</td><td>{{bytes .Checked}}</td>
 <td>{{.Mismatch}}</td><td>{{if .OK}}<span class="ok">通过</span>{{else}}<span class="bad">失败</span>{{end}}</td></tr>
 {{end}}
</table>

<div class="foot">
这张证书只证明：本程序在所列时间对所列目标的这些字节执行了上述写入与回读。
它不能证明介质固件、缓存、坏块重映射层之外的历史副本已被销毁；SSD 的备用块需要厂商级 Secure Erase 才能覆盖。
</div>
</body></html>`))
