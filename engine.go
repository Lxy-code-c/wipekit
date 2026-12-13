package main

// 擦除引擎：按「通道/阶段」把数据写满目标，再按策略回读校验。
//
// 设计上刻意保守：
//   - 只做顺序整段覆盖，不做 TRIM/ATA Secure Erase（那要看盘和固件，无法在这里承诺）；
//   - 任何一步失败都立即停止并保留已写入的事实（覆盖过就是覆盖过，中断不会更糟）；
//   - 校验默认整段回读，样本模式必须由调用方显式选择。

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

const chunkSize = 4 << 20 // 4 MB：一次顺序写，机械盘和 U 盘都不至于太碎

// Pattern 是单个通道的填充方式。
type Pattern struct {
	Name string // 给证书看的中文名
	Kind string // zero / ones / byte / random
	Byte byte   // Kind==byte 时使用
}

// PassSpec 是一趟写入 + 可选的立即校验（DoD 类标准要求每趟都校验）。
type PassSpec struct {
	Pattern
	Verify bool
}

func AlgoPasses(algo string, custom int, key []byte) ([]PassSpec, error) {
	switch algo {
	case "zero", "zeros":
		return []PassSpec{{Pattern: Pattern{Name: "全零", Kind: "zero"}, Verify: true}}, nil
	case "random", "rand":
		// 随机图案回读靠的是「写入时那一块缓冲」按同相位比对，而不是重新生成随机数
		return []PassSpec{{Pattern: Pattern{Name: "随机", Kind: "random"}, Verify: true}}, nil
	case "dod-e", "dod":
		// DoD 5220.22-M（E）：0x00 → 0xFF → 随机，每趟后校验
		return []PassSpec{
			{Pattern: Pattern{Name: "0x00", Kind: "zero"}, Verify: true},
			{Pattern: Pattern{Name: "0xFF", Kind: "byte", Byte: 0xFF}, Verify: true},
			{Pattern: Pattern{Name: "随机", Kind: "random"}, Verify: true},
		}, nil
	case "dod-ece":
		// DoD 5220.22-M（ECE）：E 做两轮，中间夹 0x96 / 0x69
		return []PassSpec{
			{Pattern: Pattern{Name: "0x00", Kind: "zero"}, Verify: true},
			{Pattern: Pattern{Name: "0xFF", Kind: "byte", Byte: 0xFF}, Verify: true},
			{Pattern: Pattern{Name: "随机", Kind: "random"}, Verify: true},
			{Pattern: Pattern{Name: "0x96", Kind: "byte", Byte: 0x96}, Verify: true},
			{Pattern: Pattern{Name: "0x69", Kind: "byte", Byte: 0x69}, Verify: true},
			{Pattern: Pattern{Name: "0x00", Kind: "zero"}, Verify: true},
			{Pattern: Pattern{Name: "随机", Kind: "random"}, Verify: true},
		}, nil
	case "gutmann":
		// Gutmann 35 趟：前 4 趟与后 4 趟随机，中间按他论文的固定表
		var out []PassSpec
		rnd := func() PassSpec { return PassSpec{Pattern: Pattern{Name: "随机", Kind: "random"}} }
		out = append(out, rnd(), rnd(), rnd(), rnd())
		for _, b := range []byte{0x55, 0xAA, 0x92, 0x49, 0x24, 0x00, 0x11, 0x22, 0x33, 0x44,
			0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x92,
			0x49, 0x24, 0x6D, 0xB6, 0xDB} {
			out = append(out, PassSpec{Pattern: Pattern{Name: fmt.Sprintf("0x%02X", b), Kind: "byte", Byte: b}})
		}
		out = append(out, rnd(), rnd(), rnd(), rnd())
		// 35 趟全量回读等于擦两遍，末趟校验足够证明最终状态
		out[len(out)-1].Verify = true
		return out, nil
	case "custom":
		if custom < 1 || custom > 128 {
			return nil, fmt.Errorf("自定义趟数要在 1–128 之间")
		}
		var out []PassSpec
		for i := 0; i < custom; i++ {
			// 交替 0x00 / 0xFF / 随机，避免连续同图案对闪存没意义
			switch i % 3 {
			case 0:
				out = append(out, PassSpec{Pattern: Pattern{Name: "0x00", Kind: "zero"}})
			case 1:
				out = append(out, PassSpec{Pattern: Pattern{Name: "0xFF", Kind: "byte", Byte: 0xFF}})
			default:
				out = append(out, PassSpec{Pattern: Pattern{Name: "随机", Kind: "random"}})
			}
		}
		// 自定义趟数可能很大，逐趟全量回读会把时间翻倍；只校验末趟的最终状态
		out[len(out)-1].Verify = true
		return out, nil
	}
	return nil, fmt.Errorf("不认识的算法：%s", algo)
}

// Progress 是一次进度快照，给命令行和网页共用。
type Progress struct {
	Phase    string  `json:"phase"` // write / verify / done / error / aborted
	Pass     int     `json:"pass"`
	Passes   int     `json:"passes"`
	PassName string  `json:"pass_name"`
	Done     int64   `json:"done"`      // 已完成的全局字节（含之前的趟）
	PassDone int64   `json:"pass_done"` // 当前这一趟已处理的字节
	Total    int64   `json:"total"`
	TotalAll int64   `json:"total_all"`
	Rate     float64 `json:"rate"`    // 字节/秒
	ETA      int64   `json:"eta_sec"` // 预估剩余秒
	Msg      string  `json:"msg"`
	At       int64   `json:"at"`
}

func (p Progress) PassPercent() float64 {
	if p.Total <= 0 {
		return 0
	}
	return float64(p.PassDone) / float64(p.Total) * 100
}

func (p Progress) Percent() float64 {
	if p.TotalAll <= 0 {
		return 0
	}
	return float64(p.Done) / float64(p.TotalAll) * 100
}

// Result 是擦除结束后要落到证书里的全部事实。
type Result struct {
	// Aborted 表示这次没有跑完：证书要照实写「中止」，而不是伪装成完成
	Aborted    bool
	Passes     []PassSpec
	Written    int64
	Verifies   []VerifyReport
	StartedAt  time.Time
	FinishedAt time.Time
	PatternSum string // 每趟图案的指纹，证书里用
}

type VerifyReport struct {
	Pass     int    `json:"pass"`
	PassName string `json:"pass_name"`
	Mode     string `json:"mode"` // full / sample / off
	Checked  int64  `json:"checked_bytes"`
	Samples  int    `json:"samples"`
	Mismatch int64  `json:"mismatch_bytes"`
	OK       bool   `json:"ok"`
}

type WipeOptions struct {
	// Size 是目标可写字节数；Truncate 为 false 表示写到 EOF 为止（文件可能比 Size 小）
	Size int64
	// VerifyMode: full / sample / off
	VerifyMode string
	Key        []byte // 随机流的密钥，证书里只记它的指纹
}

var ErrAborted = errors.New("已按用户要求中止")

// Wipe 执行完整擦除。prog 会被高频调用（约每 100 ms 一次），实现方自己节流。
func Wipe(t *os.File, size int64, passes []PassSpec, opt WipeOptions, abort <-chan struct{}, prog func(Progress)) (*Result, error) {
	if size <= 0 {
		return nil, fmt.Errorf("目标大小无效")
	}
	res := &Result{Passes: passes, StartedAt: time.Now()}

	// 用户可能在建任务、还没开写之前就点了中止：先在入口收口，别白写一轮。
	if cancelled(abort) {
		res.Aborted = true
		res.FinishedAt = time.Now()
		return res, ErrAborted
	}

	// 图案指纹：把「用哪些图案」固定下来，证书里可复核
	h := sha256.New()
	for _, p := range passes {
		fmt.Fprintf(h, "%s|%s|%02x;", p.Name, p.Kind, p.Byte)
	}
	res.PatternSum = hex.EncodeToString(h.Sum(nil))[:16]

	totalAll := size * int64(len(passes))
	var doneAll int64

	abortRes := func() (*Result, error) {
		res.Aborted = true
		res.FinishedAt = time.Now()
		return res, ErrAborted
	}
	for i, ps := range passes {
		if cancelled(abort) {
			return abortRes()
		}
		passStart := time.Now()
		startDone := doneAll
		buf, err := fillBuffer(ps.Pattern, chunkSize, opt.Key, i)
		if err != nil {
			return res, err
		}
		n, werr := writePass(t, size, buf, func(n int64) {
			doneAll = startDone + n
			report(prog, Progress{
				Phase: "write", Pass: i + 1, Passes: len(passes), PassName: ps.Name,
				Done: startDone + n, PassDone: n, Total: size, TotalAll: totalAll,
				Rate: rateOf(n, passStart), ETA: etaSeconds(totalAll-(startDone+n), rateOf(n, passStart)), At: time.Now().Unix(),
			}, passStart)
		}, abort)
		res.Written += n
		if werr != nil {
			if errors.Is(werr, ErrAborted) {
				return abortRes()
			}
			return res, fmt.Errorf("第 %d 趟（%s）写入失败：%w", i+1, ps.Name, werr)
		}
		doneAll = startDone + size

		if ps.Verify {
			mode := opt.VerifyMode
			if mode == "" {
				mode = "full"
			}
			if mode != "off" {
				verifyStart := time.Now()
				rep, err := verifyPass(t, size, buf, mode, func(checked int64) {
					report(prog, Progress{
						Phase: "verify", Pass: i + 1, Passes: len(passes), PassName: ps.Name,
						// 本趟已经写完，全局进度不能倒退回去：Done 用写完的值，PassDone 表校验
						Done: startDone + size, PassDone: checked, Total: size, TotalAll: totalAll,
						Msg:  fmt.Sprintf("校验中 %s / %s", human(checked), human(size)),
						Rate: rateOf(checked, verifyStart), ETA: etaSeconds(size-checked, rateOf(checked, verifyStart)), At: time.Now().Unix(),
					}, passStart)
				}, abort)
				if err != nil {
					if errors.Is(err, ErrAborted) {
						return abortRes()
					}
					return res, fmt.Errorf("第 %d 趟（%s）校验失败：%w", i+1, ps.Name, err)
				}
				rep.Pass = i + 1
				rep.PassName = ps.Name
				res.Verifies = append(res.Verifies, rep)
				if !rep.OK {
					return res, fmt.Errorf("第 %d 趟（%s）回读不一致：%d 字节不是期望值，盘可能已损坏或有坏块", i+1, ps.Name, rep.Mismatch)
				}
			}
		}
	}
	res.FinishedAt = time.Now()
	if prog != nil {
		prog(Progress{Phase: "done", Pass: len(passes), Passes: len(passes), Done: totalAll, PassDone: size, Total: size, TotalAll: totalAll, Msg: "完成", At: time.Now().Unix()})
	}
	return res, nil
}

// CheckVerifyMode 校验强度只接受 full / sample / off（空视为 full）。
func CheckVerifyMode(m string) error {
	switch m {
	case "", "full", "sample", "off":
		return nil
	}
	return fmt.Errorf("校验模式只能是 full / sample / off，收到 %q", m)
}

func cancelled(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func rateOf(n int64, since time.Time) float64 {
	d := time.Since(since).Seconds()
	if d <= 0.001 {
		return 0
	}
	return float64(n) / d
}

func etaSeconds(remaining int64, rate float64) int64 {
	if rate <= 0 || remaining <= 0 {
		return 0
	}
	return int64(float64(remaining) / rate)
}

// report 做节流：进度回调最多每 100 ms 一次，避免刷爆网页和日志。
var reportMu sync.Mutex
var lastReport time.Time

func report(prog func(Progress), p Progress, since time.Time) {
	if prog == nil {
		return
	}
	reportMu.Lock()
	due := time.Since(lastReport) > 100*time.Millisecond
	reportMu.Unlock()
	if !due {
		return
	}
	reportMu.Lock()
	lastReport = time.Now()
	reportMu.Unlock()
	prog(p)
}

// fillBuffer 造一块可重复写的数据。随机流用 AES-CTR（AES-NI 下接近内存带宽），
// 不用 math/rand：那个可预测，写出来的"随机"能被还原。
func fillBuffer(p Pattern, n int, key []byte, pass int) ([]byte, error) {
	buf := make([]byte, n)
	switch p.Kind {
	case "zero":
		return buf, nil
	case "ones":
		for i := range buf {
			buf[i] = 0xFF
		}
		return buf, nil
	case "byte":
		for i := range buf {
			buf[i] = p.Byte
		}
		return buf, nil
	case "random":
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		iv := make([]byte, aes.BlockSize)
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
		// 每趟换个 IV，避免同一套密文重复出现
		iv[0] ^= byte(pass + 1)
		stream := cipher.NewCTR(block, iv)
		stream.XORKeyStream(buf, buf)
		return buf, nil
	}
	return nil, fmt.Errorf("未知图案：%s", p.Kind)
}

// writePass 返回「实际写到介质上的字节数」，中止时调用方要把它算进已写量：
// 证书里写的必须是事实，不能因为没跑完就当作 0。
func writePass(t *os.File, size int64, buf []byte, onProg func(int64), abort <-chan struct{}) (int64, error) {
	if _, err := t.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	var written int64
	for written < size {
		if cancelled(abort) {
			// 中止前先落盘：证书写「已写 N 字节」，这 N 字节必须真的在介质上
			if serr := t.Sync(); serr != nil {
				return written, serr
			}
			return written, ErrAborted
		}
		n := int64(len(buf))
		if size-written < n {
			n = size - written
		}
		m, err := t.Write(buf[:n])
		written += int64(m)
		if err != nil {
			return written, err
		}
		if m == 0 {
			return written, io.ErrShortWrite
		}
		if onProg != nil {
			onProg(written)
		}
	}
	// 落到介质上再进下一步：不 Sync 的话"写完"可能还在页缓存里
	return written, t.Sync()
}

// verifyPass 用「写入时那一块真实的期望数据」做比对。
// 随机图案必须复用同一块缓冲：重新生成会得到另一串随机数，校验必然"失败"。
func verifyPass(t *os.File, size int64, expect []byte, mode string, onProg func(int64), abort <-chan struct{}) (VerifyReport, error) {
	rep := VerifyReport{Mode: mode}
	if len(expect) == 0 {
		return rep, fmt.Errorf("期望缓冲为空")
	}
	if _, err := t.Seek(0, io.SeekStart); err != nil {
		return rep, err
	}
	buf := make([]byte, len(expect))

	if mode == "sample" {
		offs := []int64{0}
		if size > int64(len(expect)) {
			offs = append(offs, size-int64(len(expect)))
		}
		rnd := make([]byte, 8)
		for i := 0; i < 32; i++ {
			if _, err := rand.Read(rnd); err != nil {
				break
			}
			v := int64(0)
			for _, b := range rnd {
				v = v<<8 | int64(b)
			}
			if v < 0 {
				v = -v
				if v == 0 {
					v = 1
				}
			}
			off := v % size
			if off > size-int64(len(expect)) {
				off = size - int64(len(expect))
			}
			if off < 0 {
				off = 0
			}
			offs = append(offs, off)
		}
		for _, off := range offs {
			if cancelled(abort) {
				return rep, ErrAborted
			}
			n := int64(len(expect))
			if off+n > size {
				n = size - off
			}
			m, err := t.ReadAt(buf[:n], off)
			if err != nil && err != io.EOF {
				return rep, err
			}
			rep.Samples++
			rep.Checked += int64(m)
			rep.Mismatch += compareMismatch(buf[:m], expect, off)
			if onProg != nil {
				onProg(rep.Checked)
			}
		}
		rep.OK = rep.Mismatch == 0
		return rep, nil
	}

	var done int64
	for done < size {
		if cancelled(abort) {
			return rep, ErrAborted
		}
		n := int64(len(buf))
		if size-done < n {
			n = size - done
		}
		m, err := io.ReadFull(t, buf[:n])
		if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
			return rep, err
		}
		rep.Checked += int64(m)
		// 一份图案块在整段里循环使用，按 (done+块内偏移) 取期望字节
		rep.Mismatch += compareMismatch(buf[:m], expect, done)
		done += int64(m)
		if onProg != nil {
			onProg(done)
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
	}
	if rep.Checked != size {
		rep.Mismatch += size - rep.Checked
	}
	rep.OK = rep.Mismatch == 0 && rep.Checked == size
	return rep, nil
}

// compareMismatch 按绝对偏移相位比较：expect 是循环使用的图案块。
// phase 是被比较区间起点在图案块里的相位（抽样读必须带，否则随机图案会全线误报）。
func compareMismatch(got, expect []byte, phase int64) int64 {
	if len(expect) == 0 {
		return int64(len(got))
	}
	L := int64(len(expect))
	ph := phase % L
	if ph < 0 {
		ph += L
	}
	var diff int64
	i := 0
	// 先补齐到图案块边界，之后整块用 memcmp（bytes.Equal）走快路径。
	// 校验成功是常态：逐字节比较 100 GB 会把校验拖成瓶颈，这里能快一个量级。
	if ph != 0 {
		n := L - ph
		if n > int64(len(got)) {
			n = int64(len(got))
		}
		for ; int64(i) < n; i++ {
			if got[i] != expect[ph+int64(i)] {
				diff++
			}
		}
		ph = 0
	}
	for ; i+len(expect) <= len(got); i += len(expect) {
		seg := got[i : i+len(expect)]
		if bytes.Equal(seg, expect) {
			continue
		}
		for j := range seg {
			if seg[j] != expect[j] {
				diff++
			}
		}
	}
	t := 0
	for ; i < len(got); i++ {
		if got[i] != expect[int64(t)%L] {
			diff++
		}
		t++
	}
	return diff
}
