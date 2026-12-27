# WStopDecryptor

[English](README.md) | **简体中文**

一款轻量、单文件独立运行的 Windows 恢复工具（支持图形界面 GUI + 命令行 CLI），用于无损解密 **WStop（`.wstop`）** Rust 勒索病毒加密的文件（后缀格式 `*.[[受害者ID]].[[邮箱]].wstop`，勒索信 `INFORMATION.txt`）——**无需支付任何赎金**。

> **零外部依赖**：基于 Windows 系统自带的 .NET Framework 4.x 编译，单文件仅约 44 KB。已在 **86,273 个文件（58.75 GB）** 及 **6.27 GB ZIP64 超大压缩包** 上实测全量校验 **0 错误**。

---

## 解密原理（加密实现漏洞）

通过对真实 `.wstop` 样本的二进制逆向分析，发现该病毒存在致命的**流密码密钥流复用（Keystream Reuse）**漏洞：

1. **整轮加密复用同一条密钥流**：同一次感染加密的所有文件均带有**完全相同的 265 字节密钥标记块**（256 字节 RSA 加密密钥块 + 9 字节 ASCII 标识），并复用**完全相同的流密码密钥与 Nonce（同一条密钥流 $K$）**，本质为明文与 $K$ 逐字节异或（XOR）。
2. **按文件大小区分两种加密模式**（严格以 `2 MB = 2,097,152` 字节为界）：
   - **原文件 $\le$ 2 MB**：在文件开头插入 265 字节标记，随后用 $K[0 \dots \text{len}-1]$ 异或加密全文。
   - **原文件 $>$ 2 MB**：仅原地加密**头部** `[0, 64KB)`、**中部** `[origLen/2, origLen/2 + 64KB)`、**尾部** `[origLen - 64KB, origLen)` **三段各 64 KB**，且**三段全部复用同一段前 64 KB 密钥流 $K[0 \dots 65535]$**，最后在末尾追加 265 字节标记；文件其余 90%–98% 数据均为未加密明文。

因此只要通过 $K = C \oplus P$ 获取对应长度的密钥流：
- **有任意 1 组已知明文对照文件**（1 个被加密的 `.wstop` 文件 + 加密前完全一致的原文件）：
  - 原大小 **$\ge$ 64 KB**（或任意 `> 2 MB` 对照）：可提取完整 64 KB 密钥流，**100% 无损解密整机全部 `> 2 MB`（无论多大）及 `≤ 64 KB` 文件**。
  - 原大小 **接近 2 MB（必须 $\le$ 2,097,152 字节）**（例如系统 `.dll`、JDK/Maven `.jar`、Mod/插件包或历史备份文件）：可提取高达 2 MB 的完整密钥流，**100% 比特级无损解密整台机器上所有文件**。
- **完全没有任何明文备份（Minecraft 服务端场景）**：内置「从 `.mca` 目录自动推导 64 KB 密钥」功能，直接利用加密区块文件中的 `0x00` 扇区填充多数投票 + 奇数扇区中部偏移错位，零明文还原出精确的 64 KB 密钥流。

---

## 核心特性

- **中英双语界面与命令行**：GUI 自动匹配系统语言，右上角支持一键实时切换 `简体中文 / English`；CLI 支持 `--lang zh|en`。
- **绝对不修改原文件**：只读源目录，大文件采用 `.tmp` 临时文件写入完成后原子重命名。
- **超大文件流式解密**：4 MB 缓冲流式处理，轻松解密 `> 4 GB` 超大压缩包（实测 6.27 GB ZIP64 秒级完成，几乎不占内存）。
- **完整支持 Windows 超长路径**：内置 `\\?\` 长路径封装，无惧超过 260 字符的深层目录。
- **整目录完整镜像与增量续传**：支持同步复制未加密原文件及空目录、保留修改时间（`--copy-plain`），以及跳过已恢复文件的增量模式（`--skip-existing`）。
- **自动加载密钥包**：将 `.wstpk` 密钥包放在 `WStopDecryptor.exe` 同目录即可启动时自动加载。
- **265 字节标记校验**：自动核对密钥标记，防止误用不同感染轮次的密钥导致输出损坏。

---

## 快速使用

前往 [Releases](https://github.com/Paipaimon/WStopDecryptor/releases) 下载 `WStopDecryptor.exe`（或按下方说明从源码自行编译）。

### 方式一：图形界面（GUI）

1. 直接双击运行 **`WStopDecryptor.exe`**（右上角可随时切换 `English` / `简体中文`）。
2. **获取或加载密钥流**（界面第 1 步）：
   - **推荐——从已知明文提取**：点击 **`从已知明文提取密钥流 (.wstpk)...`**，依次选择 1 个**原大小 $\le$ 2 MB（越接近 2 MB 越好）**的已加密 `.wstop` 文件、对应的未加密原文件，并保存 `.wstpk` 密钥包。
   - **无任何备份（MC 存档）**：点击 **`从 .mca 目录自动推导 64KB 密钥...`**，选择包含大量加密 `.mca.*.wstop`（建议 50 个以上且含 `> 2 MB` 区域文件）的文件夹，自动推导 64 KB 密钥包。
   - **已有密钥包**：点击 **`加载外部密钥文件 (.wstpk/.bin)...`**（或直接将 `.wstpk` 放在程序同目录自动加载）。
3. **开始恢复**（界面第 2 步）：
   - 选择待解密的 `.wstop` 文件或整个目录，指定一个**独立输出目录**。
   - 整目录恢复建议保持勾选 **`同时复制未加密原文件及空目录`**。
   - 点击 **`开始解密恢复`** 即可。

### 方式二：命令行（CLI）

```powershell
# 查看帮助
.\WStopDecryptor.exe --help

# 1a. 从已知明文对照文件提取密钥包（建议选接近 2 MB 且 ≤ 2 MB 的文件）
.\WStopDecryptor.exe --extract-key "C:\infected\sample.jar.[[ID]].[[email]].wstop" "C:\clean\sample.jar" "key.wstpk"

# 1b. 或从加密 Minecraft .mca 目录自动推导 64 KB 密钥包
.\WStopDecryptor.exe --auto-mca-key "C:\infected\world" "key_64kb.wstpk"

# 2. 整目录解密恢复（同步复制未加密文件 + 增量跳过已存在文件）
.\WStopDecryptor.exe --decrypt "E:\original" "E:\recovered" --key "key.wstpk" --copy-plain --skip-existing --lang zh
```

---

## 从源码编译

Windows 10/11 自带 .NET Framework 4.x 编译器（`csc.exe`），无需安装 Visual Studio 或额外 SDK：

```powershell
# 编译通用单文件版（约 44 KB，不内置任何个人密钥）
powershell -ExecutionPolicy Bypass -File .\build.ps1

# 可选：将自己的 265 字节标记与密钥流打包为个人专属单文件版
powershell -ExecutionPolicy Bypass -File .\build.ps1 -EmbedMarker .\marker_265.bin -EmbedKey .\keystream.bin
```

---

## 免责声明与安全提示

- 恢复前请**务必保留原始加密文件副本**；本工具设计上不会修改源文件。
- **切勿将个人密钥包（`.wstpk` / `.bin`）或加密样本上传到公开仓库**。
- 本项目基于 [MIT License](LICENSE) 开源，仅供合法的数据恢复与安全应急响应使用；请勿向勒索软件团伙支付赎金。
