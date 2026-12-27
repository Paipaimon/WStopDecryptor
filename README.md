# WStopDecryptor

**English** | [简体中文](README.zh-CN.md)

A lightweight, standalone Windows recovery tool (GUI + CLI) for decrypting files encrypted by the **WStop (`.wstop`)** Rust-based ransomware family (`*.[[VictimID]].[[email]].wstop`, ransom note `INFORMATION.txt`) — **without paying any ransom**.

> **Zero external dependencies**: Single ~44 KB executable built on Windows built-in .NET Framework 4.x. Tested on **86,273 files (58.75 GB)** including **> 6 GB ZIP64 archives** with **0 errors**.

---

## How It Works (Cryptographic Vulnerability)

Reverse-engineering real-world `.wstop` samples revealed a critical **stream-cipher keystream reuse** flaw:

1. **Single Static Session Keystream**: Every file encrypted in the same attack shares an **identical 265-byte key marker** (256-byte RSA-encrypted key block + 9-byte ASCII tag) and reuses the **exact same stream-cipher keystream $K$** (same key & nonce, pure XOR).
2. **File-Size Encryption Modes** (threshold = `2 MB = 2,097,152` bytes):
   - **Original size $\le$ 2 MB**: Prepends the 265-byte marker at offset `0..264`, then XORs the full payload with $K[0 \dots \text{len}-1]$.
   - **Original size $>$ 2 MB**: Encrypts **only three 64 KB (`65,536`-byte) slices** in-place — **Head** `[0, 64KB)`, **Middle** `[origLen/2, origLen/2 + 64KB)`, and **Tail** `[origLen - 64KB, origLen)` — **all three reusing the same $K[0 \dots 65535]$**, then appends the 265-byte marker at the end. The remaining 90%–98% of the file is untouched plaintext.

Because $C = P \oplus K$ with the same $K$ across all files:
- **Any single known-plaintext pair** (1 encrypted `.wstop` file + its identical unencrypted original) recovers $K$ up to that file's length:
  - A pair of size **$\ge$ 64 KB** (or any `> 2 MB` pair) recovers $K[0 \dots 65535]$, unlocking **100% of all `> 2 MB` files** (no matter how large!) and **all `≤ 64 KB` files**.
  - A pair of size **$\approx$ 2 MB** (must be **$\le$ 2,097,152 bytes**, e.g. a standard Windows DLL, JDK library, Maven `.jar`, or backup file) recovers up to the full **2 MB keystream**, unlocking **100% of all files on the entire machine**.
- **No backups at all (Minecraft servers)**: Built-in `--auto-mca-key` statistically recovers the exact 64 KB keystream $K[0 \dots 65535]$ purely from encrypted `.mca.*.wstop` region files using `0x00` sector-padding majority voting + odd-sector `MID` alignment.

---

## Features

- **Bilingual GUI & CLI**: English and Simplified Chinese (`中文 / English` live toggle in GUI, auto-detects Windows UI language, or `--lang en|zh` in CLI).
- **Non-Destructive Recovery**: Never modifies or overwrites original `.wstop` files; writes atomically via `.tmp` files.
- **Multi-GB Streaming Decryption**: 4 MB buffered streaming handles `> 4 GB` files (tested on 6.27 GB ZIP64 archives) with minimal RAM usage.
- **Windows Long-Path Support**: Natively handles paths exceeding 260 characters (`\\?\` extended path handling).
- **Complete Directory Mirroring**: Optionally copies unencrypted (non-`.wstop`) files, preserves empty directories and timestamps (`--copy-plain`), and supports incremental resume (`--skip-existing`).
- **Auto-Load Key Packages**: Place any `.wstpk` file in the same folder as `WStopDecryptor.exe` to load it automatically on startup.
- **265-Byte Marker Verification**: Prevents accidental decryption with a mismatched keystream from a different infection.

---

## Quick Start

Download `WStopDecryptor.exe` from [Releases](https://github.com/Paipaimon/WStopDecryptor/releases) (or build from source below).

### Option A: Graphical Interface (GUI)

1. Double-click **`WStopDecryptor.exe`** (click `English` / `简体中文` in the top-right corner anytime to switch language).
2. **Obtain a keystream** (Step 1 in the UI):
   - **Recommended — Known-Plaintext Extraction**: Click **`Extract Key from Known-Plaintext...`**, pick 1 encrypted `.wstop` file (ideally original size close to 2 MB, **must be $\le$ 2 MB** to extract beyond 64 KB — e.g. a standard `.dll`, `.jar`, or backed-up file), pick its exact unencrypted original, and save the `.wstpk` key package.
   - **No backups (Minecraft worlds)**: Click **`Auto-Recover 64KB from .mca Folder...`** and select a folder with encrypted `.mca.*.wstop` files (ideally 50+ files including `> 2 MB` regions) to recover the 64 KB keystream.
   - **Existing key**: Click **`Load Key File (.wstpk / .bin)...`** (or drop a `.wstpk` next to `WStopDecryptor.exe`).
3. **Decrypt** (Step 2 in the UI):
   - Choose an encrypted file or folder and a separate output folder.
   - Keep **`Copy unencrypted files & empty folders`** checked for full server/project folder recovery.
   - Click **`Start Recovery`**.

### Option B: Command Line (CLI)

```powershell
# Show help
.\WStopDecryptor.exe --help

# 1a. Extract keystream from a known-plaintext pair (<= 2 MB recommended for full coverage)
.\WStopDecryptor.exe --extract-key "C:\infected\sample.jar.[[ID]].[[email]].wstop" "C:\clean\sample.jar" "key.wstpk"

# 1b. Or auto-recover 64 KB keystream from encrypted Minecraft .mca files
.\WStopDecryptor.exe --auto-mca-key "C:\infected\world" "key_64kb.wstpk"

# 2. Decrypt a single file or entire folder (with unencrypted files copied & incremental resume)
.\WStopDecryptor.exe --decrypt "E:\infected" "E:\recovered" --key "key.wstpk" --copy-plain --skip-existing --lang en
```

---

## Building from Source

Requires Windows with .NET Framework 4.x (built into Windows 10/11 — no Visual Studio or SDK install needed):

```powershell
# Generic standalone build (~44 KB, no keystream embedded)
powershell -ExecutionPolicy Bypass -File .\build.ps1

# Optional: custom build with your own marker & keystream embedded
powershell -ExecutionPolicy Bypass -File .\build.ps1 -EmbedMarker .\marker_265.bin -EmbedKey .\keystream.bin
```

---

## Disclaimer & Safety Tips

- **Always back up your encrypted files** before attempting any recovery; this tool never modifies source files.
- **Never commit `.wstpk` or `.bin` keystream files** or victim samples to public repositories.
- This tool is provided for lawful data recovery and defensive incident response under the [MIT License](LICENSE). Do not pay ransomware operators.
