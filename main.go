package main

import (
	"bufio"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		if runtime.GOOS == "windows" {
			// 双击 exe：直接开界面
			if err := serve(8787, true); err != nil {
				fmt.Fprintf(os.Stderr, "启动失败：%v\n按回车退出…\n", err)
				bufio.NewReader(os.Stdin).ReadString('\n')
			}
			return
		}
		usage()
		return
	}
	switch os.Args[1] {
	case "list", "devices":
		cliList()
	case "serve", "gui":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		port := fs.Int("port", 8787, "监听端口（被占用会自动换一个空闲端口）")
		open := fs.Bool("open", true, "启动后自动打开浏览器")
		fs.Parse(os.Args[2:])
		if err := serve(*port, *open); err != nil {
			fmt.Fprintf(os.Stderr, "服务结束：%v\n", err)
			os.Exit(1)
		}
	case "wipe":
		cliWipe(os.Args[2:])
	case "verify":
		cliVerify(os.Args[2:])
	case "describe":
		cliDescribe(os.Args[2:])
	case "cert":
		cliCert(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("WipeKit 数据擦除系统 v%s（%s/%s）\n", appVersion, runtime.GOOS, runtime.GOARCH)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Print(`WipeKit · 数据擦除系统

用法：
  wipekit list                         列出可擦除的磁盘（含型号/序列号/是否系统盘）
  wipekit describe --target <路径>      只看目标信息与确认串，不写任何字节
  wipekit wipe --target <路径> --confirm <确认串> [选项]
  wipekit verify --target <路径>        回读检查当前内容是否全零（擦完抽查用）
  wipekit serve [--port 8787]          打开图形界面（本机网页，只监听 127.0.0.1）
  wipekit cert --check <证书.json>      复核证书摘要（字段被改过就会报不一致）
  wipekit version

wipe 选项：
  --algo zero|random|dod-e|dod-ece|gutmann|custom   默认 dod-e（0x00→0xFF→随机，逐趟校验）
  --passes N              custom 时的趟数（1–128）
  --verify full|sample|off 校验强度，默认 full（整段回读）
  --cert <路径>            证书输出，.json 或 .html
  --notes <文字>           写进证书的备注（工单号、机主等）
  --dry-run               只打印计划，不写
  --force                 允许擦还挂着的设备 / .dmg 镜像（系统盘永远拒绝）

安全约定：目标必须给出确认串（盘是序列号，文件是文件名），输错不擦；
系统盘在枚举阶段就被标记并拒绝；擦除是覆盖写，中断不会留下"半恢复"状态。
`)
}

func cliList() {
	devs, err := ListDevices()
	if err != nil {
		fmt.Fprintf(os.Stderr, "枚举失败：%v\n", err)
	} else {
		if len(devs) == 0 {
			fmt.Println("没有枚举到磁盘。可以直接用文件/镜像路径作为目标。")
		}
		for _, d := range devs {
			flags := []string{d.Kind}
			if d.Removable {
				flags = append(flags, "可移动")
			}
			if d.System {
				flags = append(flags, "系统盘·拒绝")
			}
			fmt.Printf("%-22s %-9s %s\n", d.Path, human(d.Size), strings.Join(flags, "/"))
			fmt.Printf("    %s\n", d.Describe())
			if d.Hint != "" {
				fmt.Printf("    ⚠ %s\n", d.Hint)
			}
		}
	}
	fmt.Println("\n文件/镜像也可以直接擦：wipekit describe --target ./disk.img")
}

func parseWipeFlags(args []string) (path, confirm, algo, verify, cert, notes string, passes int, dry, force bool) {
	fs := flag.NewFlagSet("wipe", flag.ExitOnError)
	fs.StringVar(&path, "target", "", "目标（设备路径或文件/镜像）")
	fs.StringVar(&confirm, "confirm", "", "确认串：盘用序列号，文件用文件名")
	fs.StringVar(&algo, "algo", "dod-e", "zero|random|dod-e|dod-ece|gutmann|custom")
	fs.IntVar(&passes, "passes", 3, "custom 算法的趟数")
	fs.StringVar(&verify, "verify", "full", "full|sample|off")
	fs.StringVar(&cert, "cert", "", "证书输出路径（.json/.html）")
	fs.StringVar(&notes, "notes", "", "写进证书的备注")
	fs.BoolVar(&dry, "dry-run", false, "只打印计划，不写")
	fs.BoolVar(&force, "force", false, "允许擦挂载中的设备或 .dmg")
	fs.Parse(args)
	return
}

func cliDescribe(args []string) {
	fs := flag.NewFlagSet("describe", flag.ExitOnError)
	target := fs.String("target", "", "目标路径")
	fs.Parse(args)
	if *target == "" {
		fmt.Fprintln(os.Stderr, "缺少 --target")
		os.Exit(2)
	}
	d, err := resolveTarget(*target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "读不到目标：%v\n", err)
		os.Exit(1)
	}
	fmt.Printf("目标：%s\n", d.Describe())
	fmt.Printf("路径：%s（%s）\n", d.Path, d.Kind)
	fmt.Printf("容量：%s（%d 字节）\n", human(d.Size), d.Size)
	if d.System {
		fmt.Println("状态：系统盘 —— 程序拒绝擦除")
	} else {
		fmt.Printf("确认串：%s\n", d.ConfirmToken())
	}
	if d.Kind == "file" {
		fmt.Println("说明：这是文件/镜像目标，擦除只写这个文件本身。")
	}
}

func cliVerify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	target := fs.String("target", "", "目标路径")
	mode := fs.String("mode", "full", "full|sample")
	fs.Parse(args)
	if *target == "" {
		fmt.Fprintln(os.Stderr, "缺少 --target")
		os.Exit(2)
	}
	d, err := resolveTarget(*target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "读不到目标：%v\n", err)
		os.Exit(1)
	}
	if err := CheckVerifyMode(*mode); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if *mode == "off" {
		// 抽查命令里"不校验"没有意义，别让它悄悄按 full 跑
		fmt.Fprintln(os.Stderr, "verify 子命令只接受 full 或 sample")
		os.Exit(2)
	}
	// 只读打开：抽查不该有任何写权限
	f, err := os.Open(d.Path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "打开失败：%v\n", err)
		os.Exit(1)
	}
	defer f.Close()
	size, err := targetSize(f, d.Kind)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	d.Size = size
	rep, err := verifyPass(f, size, make([]byte, 4<<20), *mode, nil, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "校验失败：%v\n", err)
		os.Exit(1)
	}
	fmt.Printf("读取 %s，不一致 %d 字节 → %s\n", human(rep.Checked), rep.Mismatch, map[bool]string{true: "全零，通过", false: "不是全零或读不全"}[rep.OK])
	if !rep.OK {
		os.Exit(3)
	}
}

func cliCert(args []string) {
	fs := flag.NewFlagSet("cert", flag.ExitOnError)
	check := fs.String("check", "", "要复核的 JSON 证书")
	htmlOut := fs.String("html", "", "复核通过后另存一份可打印 HTML")
	fs.Parse(args)
	if *check == "" {
		fmt.Fprintln(os.Stderr, "用法：wipekit cert --check <证书.json> [--html 输出.html]")
		os.Exit(2)
	}
	ok, want, got, err := CheckCert(*check)
	if err != nil {
		fmt.Fprintf(os.Stderr, "复核失败：%v\n", err)
		os.Exit(1)
	}
	if !ok {
		fmt.Printf("不一致：证书里的摘要 %s，按内容重算应得 %s\n字段被改过，或证书不完整。\n", got, want)
		os.Exit(3)
	}
	fmt.Printf("通过：摘要 %s 与正文一致。\n", got)
	// 只复核过的证书才渲染 HTML：摘要对不上的内容不该被做成一页"看起来正式"的证明。
	if *htmlOut != "" {
		c, err := LoadCert(*check)
		if err != nil {
			fmt.Fprintf(os.Stderr, "读取证书失败：%v\n", err)
			os.Exit(1)
		}
		if err := WriteCert(c, *htmlOut); err != nil {
			fmt.Fprintf(os.Stderr, "写出 HTML 失败：%v\n", err)
			os.Exit(1)
		}
		fmt.Printf("已重新渲染：%s\n", *htmlOut)
	}
}

func cliWipe(args []string) {
	path, confirm, algo, verify, certPath, notes, passesN, dry, force := parseWipeFlags(args)
	if path == "" {
		fmt.Fprintln(os.Stderr, "缺少 --target")
		os.Exit(2)
	}
	d, err := resolveTarget(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "读不到目标：%v\n", err)
		os.Exit(1)
	}
	fmt.Printf("目标：%s\n容量：%s（%d 字节）\n", d.Describe(), human(d.Size), d.Size)

	if err := CheckVerifyMode(verify); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		fmt.Fprintf(os.Stderr, "生成随机密钥失败：%v\n", err)
		os.Exit(1)
	}
	specs, err := AlgoPasses(algo, passesN, key)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	fmt.Printf("方式：%s，共 %d 趟（%s），校验 %s\n", algo, len(specs), specNames(specs), verify)
	if err := guardTarget(d, force); err != nil {
		fmt.Fprintf(os.Stderr, "拒绝执行：%v\n", err)
		os.Exit(4)
	}
	if dry {
		fmt.Printf("dry-run：没有写入任何字节。真正执行请给 --confirm %q\n", d.ConfirmToken())
		return
	}
	if err := d.Validate(confirm); err != nil {
		fmt.Fprintf(os.Stderr, "拒绝执行：%v\n", err)
		os.Exit(4)
	}

	lastPrint := time.Now()
	prog := func(p Progress) {
		if time.Since(lastPrint) < 500*time.Millisecond && p.Phase != "done" {
			return
		}
		lastPrint = time.Now()
		switch p.Phase {
		case "write":
			fmt.Printf("\r写入 第 %d/%d 趟 %-6s 总 %5.1f%%  %s/s  ETA %s   ",
				p.Pass, p.Passes, p.PassName, p.Percent(), human(int64(p.Rate)), dur(p.ETA))
		case "verify":
			fmt.Printf("\r校验 第 %d/%d 趟 %-6s 本趟 %5.1f%%（总 %5.1f%%）          ", p.Pass, p.Passes, p.PassName, p.PassPercent(), p.Percent())
		case "done":
			fmt.Printf("\r完成                                        \n")
		}
	}

	abort := make(chan struct{})
	// Ctrl+C 中止：覆盖过就是覆盖过，不会更糟；再按一次直接退出
	go func() {
		for i := 0; i < 2; i++ {
			waitSignal()
			if i == 0 {
				fmt.Println("\n收到中断：正在停止（已写入部分保持覆盖）…再按一次强制退出")
				close(abort)
			} else {
				os.Exit(130)
			}
		}
	}()

	f, err := OpenTarget(&d, force)
	if err != nil {
		fmt.Fprintf(os.Stderr, "打开目标失败：%v\n", err)
		os.Exit(1)
	}
	defer func() { f.Close(); releaseHeldVolumes() }()

	res, err := Wipe(f, d.Size, specs, WipeOptions{Size: d.Size, VerifyMode: verify, Key: key}, abort, prog)
	InvalidateDeviceCache()
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n擦除未完成：%v\n", err)
		if res != nil {
			// 中止/失败也要留证：写过的字节数不能只停在终端上
			st, emsg := "failed", err.Error()
			if errors.Is(err, ErrAborted) {
				st, emsg = "aborted", ""
			}
			c := NewCert(d, algo, specs, res, verify, key, notes)
			c.Status, c.Error = st, emsg
			c.Seal()
			cp := certPath
			if cp == "" {
				cp = DefaultCertPath(d)
			}
			if werr := WriteCert(c, cp); werr != nil {
				fmt.Fprintf(os.Stderr, "证书写入失败：%v\n", werr)
			} else {
				fmt.Printf("证书（状态 %s）：%s\n摘要：%s\n", st, cp, c.Digest)
			}
			if res.Written > 0 {
				fmt.Printf("已经写入 %s，这部分数据已被覆盖，不会留下可恢复的旧内容。\n", human(res.Written))
			}
		}
		os.Exit(5)
	}
	c := NewCert(d, algo, specs, res, verify, key, notes)
	if certPath == "" {
		certPath = DefaultCertPath(d)
	}
	if err := WriteCert(c, certPath); err != nil {
		fmt.Fprintf(os.Stderr, "证书写入失败：%v\n", err)
	} else {
		fmt.Printf("证书：%s\n", certPath)
	}
	fmt.Printf("摘要：%s\n", c.Digest)
}

func specNames(specs []PassSpec) string {
	var out []string
	for _, s := range specs {
		out = append(out, s.Name)
	}
	return strings.Join(out, " → ")
}

func human(n int64) string {
	f := float64(n)
	units := []string{"B", "KB", "MB", "GB", "TB", "PB"}
	i := 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.2f %s", f, units[i])
}

func dur(sec int64) string {
	if sec <= 0 {
		return "—"
	}
	d := time.Duration(sec) * time.Second
	if d > time.Hour {
		return fmt.Sprintf("%.1f 小时", d.Hours())
	}
	if d > time.Minute {
		return fmt.Sprintf("%d 分 %d 秒", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%d 秒", int(d.Seconds()))
}

func openURL(u string) {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
	case "darwin":
		_ = exec.Command("open", u).Start()
	default:
		_ = exec.Command("xdg-open", u).Start()
	}
}
