# WipeKit · 数据擦除系统

一个**不装驱动、单文件、跨平台**的数据擦除工具：把整块盘或某个文件/镜像按标准图案整段覆盖写，
逐趟回读校验，最后给出一份可复核的**擦除证书**（JSON + 可打印 HTML）。

Windows / Linux / macOS 都是同一个静态二进制；Windows 双击即开界面（本机网页，只监听 `127.0.0.1`），
也可以在命令行里跑批处理。

## 它做什么

- **目标**：物理磁盘（Windows `\\.\PhysicalDriveN`、Linux `/dev/sdX`、macOS `/dev/diskN`）、
  单个文件、磁盘镜像（`.img`/`.dmg`）。
- **算法**：
  | 算法 | 趟数 | 说明 |
  |---|---|---|
  | `zero` | 1 | 全零，最快 |
  | `random` | 1 | AES-CTR 随机流覆盖 |
  | `dod-e` | 3 | DoD 5220.22-M (E)：0x00 → 0xFF → 随机，每趟回读校验 |
  | `dod-ece` | 7 | DoD 5220.22-M (ECE)：E 两轮，中间夹 0x96 / 0x69 |
  | `gutmann` | 35 | Gutmann 经典图案表，前后各 4 趟随机 |
  | `custom` | 1–128 | 0x00 / 0xFF / 随机 循环，趟数自定 |
- **校验**：`full` 整段回读（最稳）、`sample` 首尾 + 随机 32 处、`off` 不校验。
  随机图案的校验会复用写入时那一块真实数据，不会"重新生成随机数再比对"。
- **证书**：目标（型号/序列号/容量）、算法与逐趟图案、图案指纹、随机流密钥指纹、逐趟校验结果、
  开始/结束时间、主机与操作者、备注，以及整份证书的 SHA-256 摘要（手改任何字段都会对不上）。

## 安全约定（写在代码里，不是文档口号）

1. **系统盘永远拒绝**：枚举阶段就标记成系统盘（Linux 比对 `/` 的源设备，Windows 读 `Get-Disk` 的 `IsSystem`），
   没有 force 开关能绕过。
2. **确认串**：盘用序列号、文件用文件名，必须手动原样输入；输错直接退出（退出码 4）。
3. **挂载中的设备**：Linux 上先 `umount`，否则拒绝（`--force` 明确接受才继续）。
4. **系统盘 / 未知容量的目标**：读不到容量就拒绝——宁可不擦，也不在未知大小的目标上乱写。
5. **中断安全**：Ctrl+C 只是停止后续趟次，已经写过的部分保持覆盖状态，不会留下"半恢复"的旧数据。

## 用法

```bash
wipekit list                          # 磁盘列表（型号 / 序列号 / 容量 / 是否系统盘）
wipekit describe --target /dev/sdb    # 只读：看目标与确认串
wipekit wipe --target /dev/sdb --confirm <序列号> --algo dod-e \
             --verify full --cert ./wipe-sdb.json --notes "工单 #A123"
wipekit verify --target /dev/sdb      # 擦完抽查：当前内容是否全零
wipekit cert --check ./wipe-sdb.json --html ./wipe-sdb.html   # 复核摘要；HTML 丢了就按 JSON 重出一份打印版
wipekit wipe --target ./old.img --confirm old.img --algo zero --dry-run   # 只打印计划
wipekit serve --port 8787             # 图形界面（本机网页）
```

Windows 直接双击 exe 就是界面；`--confirm` 在界面上是"把确认串原样敲一遍"，不敲对按钮不会亮。

## Windows 上要注意的两件事

1. **擦物理盘要管理员**：写 `\\.\PhysicalDriveN` 需要提权；普通权限只能看列表（走 WMI 兜底）。程序会在写盘前对盘上的卷做
   `FSCTL_LOCK_VOLUME` + `FSCTL_DISMOUNT_VOLUME`，卷里有页面文件或被程序占用时锁不住，会直接说明原因并拒绝写入（`--force` 才继续）。
2. **界面只认本机 + 一次性口令**：页面注入一枚会话口令，所有改状态的请求必须带上；`Host` 不是 127.0.0.1 / localhost 一律 403
   （防 DNS rebinding 把浏览器变成遥控器）。

## 边界（不夸大）

- 这是**覆盖写**，不是 ATA Secure Erase / NVMe Sanitize。SSD 的备用块、磨损均衡、缓存里的历史副本，
  需要厂商工具或固件命令才能覆盖；本工具不会宣称穿透固件层，证书里也写了这句话。
- 写的是"整段顺序覆盖"：不做 TRIM、不做分区表操作，擦完这块盘就是一块没有分区表的裸盘。
- macOS 只做枚举提示（`diskutil list` 解析），真正擦除请显式给 `/dev/diskN` 并确认。
- Windows 枚举依赖 `Get-Disk`（Win8/Server2012 及以上）；没有 PowerShell 或权限不足会明确报错，不会假装有列表。

## 构建

```bash
go build -trimpath -ldflags "-s -w" -o wipekit .                    # Linux/macOS
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "-H windowsgui -s -w" -o wipekit.exe .
go test ./...                                                       # 引擎与守卫用例
```

## 许可

MIT，见 [LICENSE](LICENSE)。
