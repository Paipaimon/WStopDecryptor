using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace WStopDecryptor
{
    public enum AppLang
    {
        En,
        Zh
    }

    public static class I18n
    {
        public static AppLang Current = DetectDefault();

        public static AppLang DetectDefault()
        {
            try
            {
                string iso = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName;
                if (string.Equals(iso, "zh", StringComparison.OrdinalIgnoreCase))
                    return AppLang.Zh;
            }
            catch { }
            return AppLang.En;
        }

        public static string T(string en, string zh)
        {
            return Current == AppLang.Zh ? zh : en;
        }
    }

    public enum DecryptStatus
    {
        SuccessFull,
        SuccessEmpty,
        CopiedPlain,
        SkippedExisting,
        SkippedNeedsLongerKey,
        SkippedMarkerMismatch,
        SkippedNotWstop,
        Cancelled,
        Error
    }

    public class DecryptResult
    {
        public DecryptStatus Status;
        public string SourcePath;
        public string OutputPath;
        public long OriginalSize;
        public string Message;
    }

    public class KeyMaterial
    {
        public byte[] Marker265;
        public byte[] Keystream;
        public string SourceKind; // "embedded", "file", "extracted", "recovered64k"
        public string SourceName;

        public string MarkerTag
        {
            get
            {
                if (Marker265 == null || Marker265.Length != 265) return "(none)";
                StringBuilder sb = new StringBuilder(9);
                for (int i = 256; i < 265; i++)
                {
                    byte b = Marker265[i];
                    sb.Append((b >= 0x20 && b <= 0x7E) ? (char)b : '.');
                }
                return sb.ToString();
            }
        }

        public string FormatLabel()
        {
            int len = Keystream != null ? Keystream.Length : 0;
            double mb = len / (1024.0 * 1024.0);
            if (SourceKind == "embedded")
            {
                return string.Format(
                    I18n.T("Embedded keystream ({0:N0} B / {1:F2} MB, Marker: {2})",
                           "内置密钥流 ({0:N0} B / {1:F2} MB，标记: {2})"),
                    len, mb, MarkerTag);
            }
            if (SourceKind == "extracted")
            {
                return string.Format(
                    I18n.T("Extracted keystream ({0:N0} B / {1:F2} MB, Marker: {2})",
                           "已提取密钥流 ({0:N0} B / {1:F2} MB，标记: {2})"),
                    len, mb, MarkerTag);
            }
            if (SourceKind == "recovered64k")
            {
                return string.Format(
                    I18n.T("Auto-recovered 64 KB keystream ({0:N0} B, Marker: {1})",
                           "自动推导 64 KB 密钥流 ({0:N0} B，标记: {1})"),
                    len, MarkerTag);
            }
            return string.Format(
                I18n.T("Loaded keystream ({0:N0} B / {1:F2} MB, Marker: {2}) - {3}",
                       "外部密钥流 ({0:N0} B / {1:F2} MB，标记: {2}) - {3}"),
                len, mb, MarkerTag, SourceName ?? "");
        }
    }

    public static class WStopEngine
    {
        public const int MarkerLength = 265;
        public const int Chunk64K = 65536;
        public const long SmallFileThreshold = 2097152; // 2 MB
        public const int StreamBufferSize = 4 * 1024 * 1024; // 4 MB

        public static void EnableLongPaths()
        {
            try
            {
                Type t = Type.GetType("System.AppContext");
                if (t != null)
                {
                    MethodInfo m = t.GetMethod("SetSwitch", new Type[] { typeof(string), typeof(bool) });
                    if (m != null)
                    {
                        m.Invoke(null, new object[] { "Switch.System.IO.UseLegacyPathHandling", false });
                        m.Invoke(null, new object[] { "Switch.System.IO.BlockLongPaths", false });
                    }
                }
            }
            catch { }
        }

        public static string ToLongPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return path;
            if (path.StartsWith(@"\\?\", StringComparison.Ordinal)) return path;
            string full = Path.GetFullPath(path);
            if (full.StartsWith(@"\\?\", StringComparison.Ordinal)) return full;
            if (full.StartsWith(@"\\", StringComparison.Ordinal)) return @"\\?\UNC\" + full.Substring(2);
            return @"\\?\" + full;
        }

        public static string DisplayPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return path;
            if (path.StartsWith(@"\\?\UNC\", StringComparison.Ordinal)) return @"\\" + path.Substring(8);
            if (path.StartsWith(@"\\?\", StringComparison.Ordinal)) return path.Substring(4);
            return path;
        }

        public static KeyMaterial TryLoadInitialKey()
        {
            // 1. Auto-load any .wstpk placed alongside the executable (picks largest)
            try
            {
                string exeDir = AppDomain.CurrentDomain.BaseDirectory;
                if (!string.IsNullOrEmpty(exeDir) && Directory.Exists(exeDir))
                {
                    string[] packs = Directory.GetFiles(exeDir, "*.wstpk", SearchOption.TopDirectoryOnly);
                    if (packs.Length > 0)
                    {
                        string best = packs[0];
                        long bestLen = new FileInfo(best).Length;
                        for (int i = 1; i < packs.Length; i++)
                        {
                            long l = new FileInfo(packs[i]).Length;
                            if (l > bestLen) { best = packs[i]; bestLen = l; }
                        }
                        return LoadExternalKeyFile(best, null);
                    }
                }
            }
            catch { }

            // 2. Fallback to optional embedded keystream (if custom-built with -EmbedKey)
            return TryLoadEmbeddedDefault();
        }

        public static KeyMaterial TryLoadEmbeddedDefault()
        {
            Assembly asm = Assembly.GetExecutingAssembly();
            byte[] marker = TryReadResource(asm, "marker_265.bin");
            byte[] key = TryReadResource(asm, "keystream_default.bin");
            if (marker == null || marker.Length != MarkerLength || key == null || key.Length == 0)
                return null;

            KeyMaterial km = new KeyMaterial();
            km.Marker265 = marker;
            km.Keystream = key;
            km.SourceKind = "embedded";
            return km;
        }

        private static byte[] TryReadResource(Assembly asm, string suffix)
        {
            string[] names = asm.GetManifestResourceNames();
            for (int i = 0; i < names.Length; i++)
            {
                if (names[i].EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                {
                    using (Stream s = asm.GetManifestResourceStream(names[i]))
                    {
                        byte[] buf = new byte[s.Length];
                        int read = 0;
                        while (read < buf.Length)
                        {
                            int n = s.Read(buf, read, buf.Length - read);
                            if (n <= 0) break;
                            read += n;
                        }
                        return buf;
                    }
                }
            }
            return null;
        }

        public static KeyMaterial LoadExternalKeyFile(string path, byte[] fallbackMarker)
        {
            byte[] data = File.ReadAllBytes(ToLongPath(path));
            KeyMaterial km = new KeyMaterial();
            if (data.Length > 6 + MarkerLength &&
                data[0] == 'W' && data[1] == 'S' && data[2] == 'T' &&
                data[3] == 'P' && data[4] == 'K' && data[5] == '1')
            {
                km.Marker265 = new byte[MarkerLength];
                Buffer.BlockCopy(data, 6, km.Marker265, 0, MarkerLength);
                int kLen = data.Length - 6 - MarkerLength;
                km.Keystream = new byte[kLen];
                Buffer.BlockCopy(data, 6 + MarkerLength, km.Keystream, 0, kLen);
                km.SourceKind = "file";
                km.SourceName = Path.GetFileName(path);
                return km;
            }
            if (fallbackMarker == null || fallbackMarker.Length != MarkerLength)
            {
                throw new InvalidOperationException(I18n.T(
                    "Raw .bin keystream requires an existing 265-byte marker. Please load a .wstpk key package or extract one first.",
                    "原始 .bin 密钥流缺少 265 字节标记，请加载 .wstpk 密钥包或先提取密钥包。"));
            }
            km.Marker265 = fallbackMarker;
            km.Keystream = data;
            km.SourceKind = "file";
            km.SourceName = Path.GetFileName(path);
            return km;
        }

        public static void SaveKeyPackage(string savePath, byte[] marker265, byte[] keystream)
        {
            using (FileStream fs = File.Create(ToLongPath(savePath)))
            {
                byte[] magic = Encoding.ASCII.GetBytes("WSTPK1");
                fs.Write(magic, 0, 6);
                fs.Write(marker265, 0, MarkerLength);
                fs.Write(keystream, 0, keystream.Length);
            }
        }

        public static KeyMaterial ExtractKeyFromKnownPlaintext(string encPath, string origPath, string savePath, KeyMaterial currentKey)
        {
            FileInfo encFi = new FileInfo(ToLongPath(encPath));
            FileInfo origFi = new FileInfo(ToLongPath(origPath));
            if (!encFi.Exists) throw new FileNotFoundException(I18n.T("Encrypted file not found.", "找不到加密文件。"), encPath);
            if (!origFi.Exists) throw new FileNotFoundException(I18n.T("Original plaintext file not found.", "找不到未加密原文件。"), origPath);

            long origLen = origFi.Length;
            if (encFi.Length != origLen + MarkerLength)
            {
                throw new InvalidOperationException(string.Format(
                    I18n.T("File size mismatch: encrypted file must be (original + 265 bytes).\nEncrypted: {0:N0} B, Expected: {1:N0} B",
                           "文件大小不匹配：加密文件必须为 (原大小 + 265 字节)。\n加密文件: {0:N0} B，期望大小: {1:N0} B"),
                    encFi.Length, origLen + MarkerLength));
            }
            if (origLen == 0)
            {
                throw new InvalidOperationException(I18n.T(
                    "Original file is empty (0 bytes); cannot extract keystream.",
                    "原文件为空（0 字节），无法提取密钥流。"));
            }

            byte[] marker = new byte[MarkerLength];
            byte[] extracted;

            if (origLen <= SmallFileThreshold)
            {
                int len = (int)origLen;
                extracted = new byte[len];
                using (FileStream fsEnc = File.OpenRead(ToLongPath(encPath)))
                using (FileStream fsOrig = File.OpenRead(ToLongPath(origPath)))
                {
                    ReadExact(fsEnc, marker, 0, MarkerLength);
                    byte[] encBuf = new byte[len];
                    byte[] origBuf = new byte[len];
                    ReadExact(fsEnc, encBuf, 0, len);
                    ReadExact(fsOrig, origBuf, 0, len);
                    for (int i = 0; i < len; i++) extracted[i] = (byte)(encBuf[i] ^ origBuf[i]);
                }
            }
            else
            {
                extracted = new byte[Chunk64K];
                using (FileStream fsEnc = File.OpenRead(ToLongPath(encPath)))
                using (FileStream fsOrig = File.OpenRead(ToLongPath(origPath)))
                {
                    byte[] encBuf = new byte[Chunk64K];
                    byte[] origBuf = new byte[Chunk64K];
                    ReadExact(fsEnc, encBuf, 0, Chunk64K);
                    ReadExact(fsOrig, origBuf, 0, Chunk64K);
                    for (int i = 0; i < Chunk64K; i++) extracted[i] = (byte)(encBuf[i] ^ origBuf[i]);
                    fsEnc.Seek(-MarkerLength, SeekOrigin.End);
                    ReadExact(fsEnc, marker, 0, MarkerLength);
                }
            }

            if (currentKey != null && BytesEqual(marker, currentKey.Marker265) && extracted.Length < currentKey.Keystream.Length)
            {
                byte[] merged = new byte[currentKey.Keystream.Length];
                Buffer.BlockCopy(currentKey.Keystream, 0, merged, 0, merged.Length);
                Buffer.BlockCopy(extracted, 0, merged, 0, extracted.Length);
                extracted = merged;
            }

            if (!string.IsNullOrEmpty(savePath))
                SaveKeyPackage(savePath, marker, extracted);

            KeyMaterial km = new KeyMaterial();
            km.Marker265 = marker;
            km.Keystream = extracted;
            km.SourceKind = "extracted";
            return km;
        }

        /// <summary>
        /// Automatically recover the exact 64 KB keystream from a folder of encrypted Minecraft .mca files
        /// (no plaintext backup required!) using 0x00 sector-padding majority vote + odd-sector MID alignment.
        /// </summary>
        public static KeyMaterial AutoRecover64KFromMcaFolder(string folderPath, string savePath, Action<string> log)
        {
            string root = ToLongPath(folderPath);
            string[] mcaFiles = Directory.GetFiles(root, "*.mca.*.wstop", SearchOption.AllDirectories);
            if (mcaFiles.Length < 10)
            {
                throw new InvalidOperationException(string.Format(
                    I18n.T("Found only {0} encrypted .mca.*.wstop files. At least 10 (ideally 50+, including >2MB region files) are needed for reliable 64 KB statistical recovery.",
                           "仅找到 {0} 个 .mca.*.wstop 加密文件。统计推导完整 64 KB 密钥流通常需要至少 10 个（建议 50 个以上，且含多个 >2MB 区域文件）。"),
                    mcaFiles.Length));
            }

            // Detect dominant 265-byte marker from >= 265-byte files
            Dictionary<string, byte[]> markerByTag = new Dictionary<string, byte[]>();
            Dictionary<string, int> markerCounts = new Dictionary<string, int>();
            byte[] h265 = new byte[MarkerLength];
            byte[] t265 = new byte[MarkerLength];

            for (int i = 0; i < mcaFiles.Length; i++)
            {
                FileInfo fi = new FileInfo(mcaFiles[i]);
                if (fi.Length < MarkerLength) continue;
                using (FileStream fs = File.OpenRead(mcaFiles[i]))
                {
                    if (fi.Length - MarkerLength <= SmallFileThreshold)
                    {
                        ReadExact(fs, h265, 0, MarkerLength);
                        string key = Convert.ToBase64String(h265);
                        if (!markerCounts.ContainsKey(key)) { markerCounts[key] = 0; markerByTag[key] = (byte[])h265.Clone(); }
                        markerCounts[key]++;
                    }
                    else
                    {
                        fs.Seek(-MarkerLength, SeekOrigin.End);
                        ReadExact(fs, t265, 0, MarkerLength);
                        string key = Convert.ToBase64String(t265);
                        if (!markerCounts.ContainsKey(key)) { markerCounts[key] = 0; markerByTag[key] = (byte[])t265.Clone(); }
                        markerCounts[key]++;
                    }
                }
            }

            byte[] bestMarker = null;
            int bestMarkerVotes = 0;
            foreach (KeyValuePair<string, int> kv in markerCounts)
            {
                if (kv.Value > bestMarkerVotes) { bestMarkerVotes = kv.Value; bestMarker = markerByTag[kv.Key]; }
            }
            if (bestMarker == null)
                throw new InvalidOperationException(I18n.T("Failed to detect 265-byte WStop marker.", "未能识别有效的 265 字节 WStop 标记。"));

            List<byte[]> allSlices = new List<byte[]>();
            List<byte[]> oddMidSlices = new List<byte[]>();

            for (int i = 0; i < mcaFiles.Length; i++)
            {
                FileInfo fi = new FileInfo(mcaFiles[i]);
                long orig = fi.Length - MarkerLength;
                if (orig < 8192) continue;
                using (FileStream fs = File.OpenRead(mcaFiles[i]))
                {
                    ReadExact(fs, h265, 0, MarkerLength);
                    bool isHead = BytesEqual(h265, bestMarker);
                    if (isHead)
                    {
                        int avail = (int)Math.Min(Chunk64K, orig);
                        byte[] buf = new byte[avail];
                        ReadExact(fs, buf, 0, avail);
                        allSlices.Add(buf);
                    }
                    else
                    {
                        fs.Seek(-MarkerLength, SeekOrigin.End);
                        ReadExact(fs, t265, 0, MarkerLength);
                        if (!BytesEqual(t265, bestMarker)) continue;

                        fs.Seek(0, SeekOrigin.Begin);
                        byte[] h = new byte[Chunk64K]; ReadExact(fs, h, 0, Chunk64K); allSlices.Add(h);
                        long mid = orig / 2;
                        fs.Seek(mid, SeekOrigin.Begin);
                        byte[] m = new byte[Chunk64K]; ReadExact(fs, m, 0, Chunk64K);
                        allSlices.Add(m);
                        if ((mid % 4096) == 2048) oddMidSlices.Add(m);
                        fs.Seek(orig - Chunk64K, SeekOrigin.Begin);
                        byte[] t = new byte[Chunk64K]; ReadExact(fs, t, 0, Chunk64K); allSlices.Add(t);
                    }
                }
            }

            if (log != null)
            {
                log(string.Format(
                    I18n.T("Collected {0} MCA slices ({1} odd-aligned MID slices) for marker {2}.",
                           "已采集 {0} 个 MCA 切片（含 {1} 个错位中部切片），标记: {2}。"),
                    allSlices.Count, oddMidSlices.Count, Encoding.ASCII.GetString(bestMarker, 256, 9)));
            }
            if (oddMidSlices.Count < 3)
            {
                throw new InvalidOperationException(string.Format(
                    I18n.T("Only {0} odd-sector >2MB .mca files found (need at least 3 to eliminate chunk-header bias). Please use Known-Plaintext Extraction instead.",
                           "仅找到 {0} 个奇数扇区 >2MB 的 .mca 文件（至少需要 3 个以消除区块头偏差）。请改用「从已知明文提取密钥流」。"),
                    oddMidSlices.Count));
            }

            byte[] k64 = new byte[Chunk64K];
            int[] cnt = new int[256];
            for (int i = 0; i < Chunk64K; i++)
            {
                List<byte[]> src = (i >= 8192 && (i % 4096) < 512) ? oddMidSlices : allSlices;
                Array.Clear(cnt, 0, 256);
                for (int b = 0; b < src.Count; b++)
                    if (i < src[b].Length) cnt[src[b][i]]++;
                int bb = 0, bc = -1;
                for (int v = 0; v < 256; v++) if (cnt[v] > bc) { bc = cnt[v]; bb = v; }
                k64[i] = (byte)bb;
            }

            if (!string.IsNullOrEmpty(savePath))
                SaveKeyPackage(savePath, bestMarker, k64);

            KeyMaterial km = new KeyMaterial();
            km.Marker265 = bestMarker;
            km.Keystream = k64;
            km.SourceKind = "recovered64k";
            return km;
        }

        public static string StripWstopName(string fileName)
        {
            int idx = fileName.IndexOf(".[[", StringComparison.Ordinal);
            if (idx > 0) return fileName.Substring(0, idx);
            if (fileName.EndsWith(".wstop", StringComparison.OrdinalIgnoreCase))
                return fileName.Substring(0, fileName.Length - 6);
            return fileName;
        }

        public static bool BytesEqual(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
            return true;
        }

        private static void ReadExact(Stream s, byte[] buf, int offset, int count)
        {
            int total = 0;
            while (total < count)
            {
                int n = s.Read(buf, offset + total, count - total);
                if (n <= 0) throw new EndOfStreamException("Unexpected end of stream.");
                total += n;
            }
        }

        private static void ApplyXorRange(byte[] buf, int bufLen, long bufFileOffset, long encStart, long encLen, byte[] key)
        {
            long bufEnd = bufFileOffset + bufLen;
            long encEnd = encStart + encLen;
            long ovStart = Math.Max(bufFileOffset, encStart);
            long ovEnd = Math.Min(bufEnd, encEnd);
            if (ovStart >= ovEnd) return;

            int bIdx = (int)(ovStart - bufFileOffset);
            int kIdx = (int)(ovStart - encStart);
            int count = (int)(ovEnd - ovStart);
            for (int i = 0; i < count; i++)
                buf[bIdx + i] ^= key[kIdx + i];
        }

        public static DecryptResult CopyPlainFile(
            string srcPath,
            string dstPath,
            bool skipExisting,
            Action<long, long> onBytesProgress,
            Func<bool> isCancelled)
        {
            srcPath = ToLongPath(srcPath);
            dstPath = ToLongPath(dstPath);
            DecryptResult res = new DecryptResult();
            res.SourcePath = DisplayPath(srcPath);
            res.OutputPath = DisplayPath(dstPath);

            try
            {
                FileInfo fi = new FileInfo(srcPath);
                if (!fi.Exists)
                {
                    res.Status = DecryptStatus.Error;
                    res.Message = I18n.T("Source file not found", "源文件不存在");
                    return res;
                }
                long len = fi.Length;
                res.OriginalSize = len;

                if (skipExisting && File.Exists(dstPath) && new FileInfo(dstPath).Length == len)
                {
                    if (onBytesProgress != null) onBytesProgress(len, len);
                    res.Status = DecryptStatus.SkippedExisting;
                    res.Message = I18n.T("Already exists with matching size, skipped", "已存在且大小一致，跳过");
                    return res;
                }

                string outDir = Path.GetDirectoryName(dstPath);
                if (!string.IsNullOrEmpty(outDir) && !Directory.Exists(outDir))
                    Directory.CreateDirectory(outDir);

                if (File.Exists(dstPath))
                {
                    FileAttributes attr = File.GetAttributes(dstPath);
                    if ((attr & FileAttributes.ReadOnly) != 0)
                        File.SetAttributes(dstPath, attr & ~FileAttributes.ReadOnly);
                }

                if (len <= StreamBufferSize)
                {
                    File.Copy(srcPath, dstPath, true);
                    if (onBytesProgress != null) onBytesProgress(len, len);
                }
                else
                {
                    byte[] ioBuf = new byte[StreamBufferSize];
                    long written = 0;
                    string tmpPath = dstPath + ".copying.tmp";
                    try
                    {
                        using (FileStream fsIn = new FileStream(srcPath, FileMode.Open, FileAccess.Read, FileShare.Read, StreamBufferSize))
                        using (FileStream fsOut = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None, StreamBufferSize))
                        {
                            while (written < len)
                            {
                                if (isCancelled != null && isCancelled())
                                {
                                    res.Status = DecryptStatus.Cancelled;
                                    res.Message = I18n.T("Cancelled by user", "用户已取消");
                                    return res;
                                }
                                int n = fsIn.Read(ioBuf, 0, ioBuf.Length);
                                if (n <= 0) break;
                                fsOut.Write(ioBuf, 0, n);
                                written += n;
                                if (onBytesProgress != null) onBytesProgress(written, len);
                            }
                        }
                        if (File.Exists(dstPath)) File.Delete(dstPath);
                        File.Move(tmpPath, dstPath);
                    }
                    finally
                    {
                        if (File.Exists(tmpPath)) { try { File.Delete(tmpPath); } catch { } }
                    }
                }

                try { File.SetLastWriteTimeUtc(dstPath, fi.LastWriteTimeUtc); } catch { }
                res.Status = DecryptStatus.CopiedPlain;
                res.Message = string.Format(I18n.T("Copied unencrypted file ({0:N0} B)", "已原样复制未加密文件 ({0:N0} B)"), len);
                return res;
            }
            catch (Exception ex)
            {
                res.Status = DecryptStatus.Error;
                res.Message = I18n.T("Copy error: ", "复制错误: ") + ex.Message;
                return res;
            }
        }

        public static DecryptResult DecryptFile(
            string srcPath,
            string dstPath,
            KeyMaterial km,
            bool skipExisting,
            Action<long, long> onBytesProgress,
            Func<bool> isCancelled)
        {
            srcPath = ToLongPath(srcPath);
            dstPath = ToLongPath(dstPath);
            DecryptResult res = new DecryptResult();
            res.SourcePath = DisplayPath(srcPath);
            res.OutputPath = DisplayPath(dstPath);

            try
            {
                if (km == null || km.Keystream == null || km.Marker265 == null)
                {
                    res.Status = DecryptStatus.SkippedNeedsLongerKey;
                    res.Message = I18n.T("No keystream loaded", "尚未加载密钥流");
                    return res;
                }

                FileInfo fi = new FileInfo(srcPath);
                if (!fi.Exists)
                {
                    res.Status = DecryptStatus.Error;
                    res.Message = I18n.T("Source file not found", "源文件不存在");
                    return res;
                }
                if (fi.Length < MarkerLength)
                {
                    res.Status = DecryptStatus.SkippedNotWstop;
                    res.Message = I18n.T("File smaller than 265 bytes (not WStop)", "文件小于 265 字节，不是 WStop 加密文件");
                    return res;
                }

                long totalLen = fi.Length;
                long origLen = totalLen - MarkerLength;
                res.OriginalSize = origLen;

                if (skipExisting && File.Exists(dstPath) && new FileInfo(dstPath).Length == origLen)
                {
                    if (onBytesProgress != null) onBytesProgress(origLen, origLen);
                    res.Status = DecryptStatus.SkippedExisting;
                    res.Message = I18n.T("Already exists with matching size, skipped", "已存在且大小一致，跳过");
                    return res;
                }

                byte[] head265 = new byte[MarkerLength];
                byte[] tail265 = new byte[MarkerLength];

                using (FileStream fsIn = new FileStream(srcPath, FileMode.Open, FileAccess.Read, FileShare.Read, StreamBufferSize))
                {
                    ReadExact(fsIn, head265, 0, MarkerLength);
                    fsIn.Seek(-MarkerLength, SeekOrigin.End);
                    ReadExact(fsIn, tail265, 0, MarkerLength);

                    bool headMatch = BytesEqual(head265, km.Marker265);
                    bool tailMatch = BytesEqual(tail265, km.Marker265);

                    if (!headMatch && !tailMatch)
                    {
                        res.Status = DecryptStatus.SkippedMarkerMismatch;
                        res.Message = string.Format(
                            I18n.T("265-byte key marker mismatch (expected {0})", "265 字节密钥标记不匹配（期望 {0}）"),
                            km.MarkerTag);
                        return res;
                    }

                    string outDir = Path.GetDirectoryName(dstPath);
                    if (!string.IsNullOrEmpty(outDir) && !Directory.Exists(outDir))
                        Directory.CreateDirectory(outDir);

                    if (File.Exists(dstPath))
                    {
                        FileAttributes attr = File.GetAttributes(dstPath);
                        if ((attr & FileAttributes.ReadOnly) != 0)
                            File.SetAttributes(dstPath, attr & ~FileAttributes.ReadOnly);
                    }

                    if (origLen == 0)
                    {
                        File.WriteAllBytes(dstPath, new byte[0]);
                        try { File.SetLastWriteTimeUtc(dstPath, fi.LastWriteTimeUtc); } catch { }
                        if (onBytesProgress != null) onBytesProgress(0, 0);
                        res.Status = DecryptStatus.SuccessEmpty;
                        res.Message = I18n.T("Restored empty file (0 B)", "空文件 (0 B) 已还原");
                        return res;
                    }

                    if (headMatch)
                    {
                        if (origLen > km.Keystream.Length)
                        {
                            res.Status = DecryptStatus.SkippedNeedsLongerKey;
                            res.Message = string.Format(
                                I18n.T("Requires at least {0:N0} B keystream (loaded: {1:N0} B)",
                                       "需要至少 {0:N0} 字节密钥流（当前仅 {1:N0} 字节）"),
                                origLen, km.Keystream.Length);
                            return res;
                        }

                        byte[] buf = new byte[origLen];
                        fsIn.Seek(MarkerLength, SeekOrigin.Begin);
                        ReadExact(fsIn, buf, 0, (int)origLen);
                        for (int i = 0; i < buf.Length; i++) buf[i] ^= km.Keystream[i];
                        File.WriteAllBytes(dstPath, buf);
                        try { File.SetLastWriteTimeUtc(dstPath, fi.LastWriteTimeUtc); } catch { }
                        if (onBytesProgress != null) onBytesProgress(origLen, origLen);
                        res.Status = DecryptStatus.SuccessFull;
                        res.Message = string.Format(
                            I18n.T("100% decrypted ({0:N0} B, full-file mode)", "100% 完整解密 ({0:N0} B，全文模式)"),
                            origLen);
                        return res;
                    }

                    if (km.Keystream.Length < Chunk64K)
                    {
                        res.Status = DecryptStatus.SkippedNeedsLongerKey;
                        res.Message = I18n.T("Large-file mode requires a full 64 KB keystream", "大文件模式需要完整 64 KB 密钥流");
                        return res;
                    }

                    long midStart = origLen / 2;
                    long tailStart = origLen - Chunk64K;
                    byte[] ioBuf = new byte[StreamBufferSize];
                    long written = 0;
                    string tmpPath = dstPath + ".decrypting.tmp";

                    try
                    {
                        fsIn.Seek(0, SeekOrigin.Begin);
                        using (FileStream fsOut = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None, StreamBufferSize))
                        {
                            while (written < origLen)
                            {
                                if (isCancelled != null && isCancelled())
                                {
                                    res.Status = DecryptStatus.Cancelled;
                                    res.Message = I18n.T("Cancelled by user", "用户已取消");
                                    return res;
                                }

                                int toRead = (int)Math.Min(ioBuf.Length, origLen - written);
                                int n = fsIn.Read(ioBuf, 0, toRead);
                                if (n <= 0) throw new EndOfStreamException("Unexpected EOF while reading source file.");

                                ApplyXorRange(ioBuf, n, written, 0, Chunk64K, km.Keystream);
                                ApplyXorRange(ioBuf, n, written, midStart, Chunk64K, km.Keystream);
                                ApplyXorRange(ioBuf, n, written, tailStart, Chunk64K, km.Keystream);

                                fsOut.Write(ioBuf, 0, n);
                                written += n;

                                if (onBytesProgress != null) onBytesProgress(written, origLen);
                            }
                        }

                        if (File.Exists(dstPath)) File.Delete(dstPath);
                        File.Move(tmpPath, dstPath);
                        try { File.SetLastWriteTimeUtc(dstPath, fi.LastWriteTimeUtc); } catch { }
                    }
                    finally
                    {
                        if (File.Exists(tmpPath)) { try { File.Delete(tmpPath); } catch { } }
                    }

                    res.Status = DecryptStatus.SuccessFull;
                    res.Message = string.Format(
                        I18n.T("100% decrypted ({0:N0} B / {1:F2} GB, 3x64KB mode)", "100% 完整解密 ({0:N0} B / {1:F2} GB，三段 64KB 模式)"),
                        origLen, origLen / (1024.0 * 1024.0 * 1024.0));
                    return res;
                }
            }
            catch (Exception ex)
            {
                res.Status = DecryptStatus.Error;
                res.Message = I18n.T("Error: ", "错误: ") + ex.Message;
                return res;
            }
        }

        public static void EnsureAllDirectories(string srcRoot, string dstRoot)
        {
            string srcFull = ToLongPath(srcRoot).TrimEnd('\\');
            string dstBase = ToLongPath(dstRoot).TrimEnd('\\');
            string dstPrefix = dstBase + "\\";
            Directory.CreateDirectory(dstBase);
            string[] dirs = Directory.GetDirectories(srcFull, "*", SearchOption.AllDirectories);
            for (int i = 0; i < dirs.Length; i++)
            {
                string dFull = ToLongPath(dirs[i]);
                if (dFull.StartsWith(dstPrefix, StringComparison.OrdinalIgnoreCase)) continue;
                string rel = dFull.Substring(srcFull.Length + 1);
                Directory.CreateDirectory(Path.Combine(dstBase, rel));
            }
        }
    }

    public class MainForm : Form
    {
        private KeyMaterial _km;
        private volatile bool _cancelRequested = false;
        private bool _isRunning = false;

        private GroupBox grpKey;
        private Label lblKeyStatus;
        private Button btnExtractKey;
        private Button btnAutoMcaKey;
        private Button btnLoadKey;
        private Button btnLangToggle;

        private GroupBox grpPath;
        private Label lblIn;
        private TextBox txtInput;
        private Button btnPickFile;
        private Button btnPickFolder;
        private Label lblOut;
        private TextBox txtOutput;
        private Button btnPickOutput;
        private CheckBox chkCopyPlain;
        private CheckBox chkSkipExisting;

        private Button btnStart;
        private Button btnCancel;
        private ProgressBar progressBar;
        private Label lblProgress;
        private TextBox txtLog;

        public MainForm(KeyMaterial km)
        {
            _km = km;
            InitUI();
            ApplyLanguage();
        }

        private void InitUI()
        {
            this.Size = new Size(840, 640);
            this.MinimumSize = new Size(780, 560);
            this.StartPosition = FormStartPosition.CenterScreen;
            this.Font = new Font("Segoe UI", 9F);

            grpKey = new GroupBox();
            grpKey.Location = new Point(12, 12);
            grpKey.Size = new Size(800, 86);
            grpKey.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;

            lblKeyStatus = new Label();
            lblKeyStatus.Location = new Point(12, 24);
            lblKeyStatus.Size = new Size(660, 20);
            lblKeyStatus.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;

            btnLangToggle = new Button();
            btnLangToggle.Location = new Point(682, 18);
            btnLangToggle.Size = new Size(106, 26);
            btnLangToggle.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnLangToggle.Click += OnToggleLangClick;

            btnExtractKey = new Button();
            btnExtractKey.Location = new Point(12, 50);
            btnExtractKey.Size = new Size(276, 26);
            btnExtractKey.Click += OnExtractKeyClick;

            btnAutoMcaKey = new Button();
            btnAutoMcaKey.Location = new Point(296, 50);
            btnAutoMcaKey.Size = new Size(256, 26);
            btnAutoMcaKey.Click += OnAutoMcaKeyClick;

            btnLoadKey = new Button();
            btnLoadKey.Location = new Point(560, 50);
            btnLoadKey.Size = new Size(228, 26);
            btnLoadKey.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            btnLoadKey.Click += OnLoadKeyClick;

            grpKey.Controls.Add(lblKeyStatus);
            grpKey.Controls.Add(btnLangToggle);
            grpKey.Controls.Add(btnExtractKey);
            grpKey.Controls.Add(btnAutoMcaKey);
            grpKey.Controls.Add(btnLoadKey);

            grpPath = new GroupBox();
            grpPath.Location = new Point(12, 106);
            grpPath.Size = new Size(800, 134);
            grpPath.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;

            lblIn = new Label();
            lblIn.Location = new Point(12, 28);
            lblIn.Size = new Size(110, 22);

            txtInput = new TextBox();
            txtInput.Location = new Point(126, 25);
            txtInput.Size = new Size(466, 24);
            txtInput.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;

            btnPickFile = new Button();
            btnPickFile.Location = new Point(600, 24);
            btnPickFile.Size = new Size(90, 26);
            btnPickFile.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnPickFile.Click += OnPickFileClick;

            btnPickFolder = new Button();
            btnPickFolder.Location = new Point(698, 24);
            btnPickFolder.Size = new Size(90, 26);
            btnPickFolder.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnPickFolder.Click += OnPickFolderClick;

            lblOut = new Label();
            lblOut.Location = new Point(12, 64);
            lblOut.Size = new Size(110, 22);

            txtOutput = new TextBox();
            txtOutput.Location = new Point(126, 61);
            txtOutput.Size = new Size(564, 24);
            txtOutput.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;

            btnPickOutput = new Button();
            btnPickOutput.Location = new Point(698, 60);
            btnPickOutput.Size = new Size(90, 26);
            btnPickOutput.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnPickOutput.Click += OnPickOutputClick;

            chkCopyPlain = new CheckBox();
            chkCopyPlain.Checked = true;
            chkCopyPlain.Location = new Point(126, 98);
            chkCopyPlain.Size = new Size(340, 24);

            chkSkipExisting = new CheckBox();
            chkSkipExisting.Checked = false;
            chkSkipExisting.Location = new Point(474, 98);
            chkSkipExisting.Size = new Size(314, 24);

            grpPath.Controls.Add(lblIn);
            grpPath.Controls.Add(txtInput);
            grpPath.Controls.Add(btnPickFile);
            grpPath.Controls.Add(btnPickFolder);
            grpPath.Controls.Add(lblOut);
            grpPath.Controls.Add(txtOutput);
            grpPath.Controls.Add(btnPickOutput);
            grpPath.Controls.Add(chkCopyPlain);
            grpPath.Controls.Add(chkSkipExisting);

            btnStart = new Button();
            btnStart.Location = new Point(12, 250);
            btnStart.Size = new Size(156, 34);
            btnStart.BackColor = Color.FromArgb(0, 120, 215);
            btnStart.ForeColor = Color.White;
            btnStart.FlatStyle = FlatStyle.Flat;
            btnStart.Click += OnStartClick;

            btnCancel = new Button();
            btnCancel.Location = new Point(176, 250);
            btnCancel.Size = new Size(96, 34);
            btnCancel.Enabled = false;
            btnCancel.Click += OnCancelClick;

            lblProgress = new Label();
            lblProgress.Location = new Point(284, 258);
            lblProgress.Size = new Size(528, 22);
            lblProgress.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;

            progressBar = new ProgressBar();
            progressBar.Location = new Point(12, 292);
            progressBar.Size = new Size(800, 22);
            progressBar.Minimum = 0;
            progressBar.Maximum = 1000;
            progressBar.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;

            txtLog = new TextBox();
            txtLog.Location = new Point(12, 324);
            txtLog.Size = new Size(800, 266);
            txtLog.Multiline = true;
            txtLog.ReadOnly = true;
            txtLog.ScrollBars = ScrollBars.Both;
            txtLog.WordWrap = false;
            txtLog.Font = new Font("Consolas", 9F);
            txtLog.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;

            this.Controls.Add(grpKey);
            this.Controls.Add(grpPath);
            this.Controls.Add(btnStart);
            this.Controls.Add(btnCancel);
            this.Controls.Add(lblProgress);
            this.Controls.Add(progressBar);
            this.Controls.Add(txtLog);
        }

        private void ApplyLanguage()
        {
            this.Font = new Font(I18n.Current == AppLang.Zh ? "Microsoft YaHei UI" : "Segoe UI", 9F);
            this.Text = I18n.T("WStop (.wstop) Ransomware Decryptor v1.2", "WStop (.wstop) 勒索文件恢复工具 v1.2");
            btnLangToggle.Text = I18n.Current == AppLang.Zh ? "English" : "简体中文";

            grpKey.Text = I18n.T(
                "1. Keystream (Extract from 1 known-plaintext pair <=2MB, recover 64KB from .mca, or load .wstpk)",
                "1. 密钥流（从 1 组 ≤2MB 已知明文提取、从 .mca 自动推导 64KB，或加载 .wstpk 密钥包）");
            btnExtractKey.Text = I18n.T("Extract Key from Known-Plaintext...", "从已知明文提取密钥流 (.wstpk)...");
            btnAutoMcaKey.Text = I18n.T("Auto-Recover 64KB from .mca Folder...", "从 .mca 目录自动推导 64KB 密钥...");
            btnLoadKey.Text = I18n.T("Load Key File (.wstpk / .bin)...", "加载外部密钥文件 (.wstpk/.bin)...");

            grpPath.Text = I18n.T(
                "2. Select Encrypted File or Folder (Original files are never modified)",
                "2. 选择待恢复的 .wstop 文件或目录（绝不修改原文件）");
            lblIn.Text = I18n.T("Input Path:", "加密文件/目录:");
            btnPickFile.Text = I18n.T("File...", "选择文件...");
            btnPickFolder.Text = I18n.T("Folder...", "选择目录...");
            lblOut.Text = I18n.T("Output Folder:", "恢复输出目录:");
            btnPickOutput.Text = I18n.T("Browse...", "浏览...");
            chkCopyPlain.Text = I18n.T("Copy unencrypted files & empty folders", "同时复制未加密原文件及空目录");
            chkSkipExisting.Text = I18n.T("Incremental (skip existing same-size files)", "增量模式（跳过已存在且大小一致的文件）");

            btnStart.Text = I18n.T("Start Recovery", "开始解密恢复");
            btnCancel.Text = I18n.T("Cancel", "取消");
            if (!_isRunning)
            {
                lblProgress.Text = I18n.T(
                    "Ready. Supports >4GB streaming decryption, long paths (>260 chars), and batch folder recovery.",
                    "就绪。支持 >4GB 超大文件流式解密、超长路径 (>260 字符) 与整目录全量/增量恢复。");
            }

            UpdateKeyLabel();
        }

        private void UpdateKeyLabel()
        {
            if (_km == null)
            {
                lblKeyStatus.ForeColor = Color.DarkOrange;
                lblKeyStatus.Text = I18n.T(
                    "No keystream loaded yet — extract from a known-plaintext pair, auto-recover from .mca, or load a .wstpk file.",
                    "尚未加载密钥流 —— 请先从已知明文提取、从 .mca 目录自动推导，或加载 .wstpk 密钥包。");
            }
            else
            {
                lblKeyStatus.ForeColor = Color.DarkGreen;
                lblKeyStatus.Text = I18n.T("Active key: ", "当前密钥: ") + _km.FormatLabel();
            }
        }

        private void OnToggleLangClick(object sender, EventArgs e)
        {
            I18n.Current = (I18n.Current == AppLang.Zh) ? AppLang.En : AppLang.Zh;
            ApplyLanguage();
        }

        private void AppendLog(string line)
        {
            if (this.InvokeRequired)
            {
                this.BeginInvoke(new Action<string>(AppendLog), line);
                return;
            }
            if (txtLog.TextLength > 200000) txtLog.Clear();
            txtLog.AppendText(string.Format("[{0}] {1}{2}", DateTime.Now.ToString("HH:mm:ss"), line, Environment.NewLine));
        }

        private void OnPickFileClick(object sender, EventArgs e)
        {
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Filter = I18n.T("WStop Encrypted Files (*.wstop)|*.wstop|All Files (*.*)|*.*", "WStop 加密文件 (*.wstop)|*.wstop|所有文件 (*.*)|*.*");
                ofd.Title = I18n.T("Select encrypted .wstop file", "选择要解密的 .wstop 文件");
                if (ofd.ShowDialog() == DialogResult.OK)
                {
                    txtInput.Text = ofd.FileName;
                    if (string.IsNullOrWhiteSpace(txtOutput.Text))
                        txtOutput.Text = Path.Combine(Path.GetDirectoryName(ofd.FileName), "recovered");
                }
            }
        }

        private void OnPickFolderClick(object sender, EventArgs e)
        {
            using (FolderBrowserDialog fbd = new FolderBrowserDialog())
            {
                fbd.Description = I18n.T("Select source folder containing encrypted files", "选择要恢复的源文件夹");
                if (fbd.ShowDialog() == DialogResult.OK)
                {
                    txtInput.Text = fbd.SelectedPath;
                    if (string.IsNullOrWhiteSpace(txtOutput.Text))
                        txtOutput.Text = Path.Combine(Path.GetDirectoryName(fbd.SelectedPath) ?? fbd.SelectedPath, "recovered");
                }
            }
        }

        private void OnPickOutputClick(object sender, EventArgs e)
        {
            using (FolderBrowserDialog fbd = new FolderBrowserDialog())
            {
                fbd.Description = I18n.T("Select output folder for recovered files", "选择恢复后的文件保存目录");
                if (fbd.ShowDialog() == DialogResult.OK)
                    txtOutput.Text = fbd.SelectedPath;
            }
        }

        private void OnLoadKeyClick(object sender, EventArgs e)
        {
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Filter = I18n.T("Keystream Files (*.wstpk;*.bin)|*.wstpk;*.bin|All Files (*.*)|*.*", "密钥文件 (*.wstpk;*.bin)|*.wstpk;*.bin|所有文件 (*.*)|*.*");
                ofd.Title = I18n.T("Select keystream package (.wstpk) or raw .bin", "选择外部密钥流文件");
                if (ofd.ShowDialog() == DialogResult.OK)
                {
                    try
                    {
                        byte[] fallback = _km != null ? _km.Marker265 : null;
                        _km = WStopEngine.LoadExternalKeyFile(ofd.FileName, fallback);
                        UpdateKeyLabel();
                        AppendLog(I18n.T("Loaded key: ", "已加载密钥: ") + _km.FormatLabel());
                    }
                    catch (Exception ex)
                    {
                        MessageBox.Show(ex.Message, I18n.T("Error", "错误"), MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                }
            }
        }

        private void OnExtractKeyClick(object sender, EventArgs e)
        {
            string encPath = null, origPath = null, savePath = null;
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Filter = I18n.T("WStop Encrypted Files (*.wstop)|*.wstop|All Files (*.*)|*.*", "WStop 加密文件 (*.wstop)|*.wstop|所有文件 (*.*)|*.*");
                ofd.Title = I18n.T("Step 1/3: Select an encrypted .wstop file (ideally original size close to 2 MB, <= 2 MB)",
                                   "第 1 步：选择 1 个原大小 ≤ 2 MB（越接近 2 MB 越好）的已加密 .wstop 文件");
                if (ofd.ShowDialog() != DialogResult.OK) return;
                encPath = ofd.FileName;
            }
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Filter = I18n.T("All Files (*.*)|*.*", "所有文件 (*.*)|*.*");
                ofd.Title = I18n.T("Step 2/3: Select the matching unencrypted original file",
                                   "第 2 步：选择对应的未加密原文件（必须与加密前完全一致）");
                if (ofd.ShowDialog() != DialogResult.OK) return;
                origPath = ofd.FileName;
            }
            using (SaveFileDialog sfd = new SaveFileDialog())
            {
                sfd.Filter = I18n.T("WStop Key Package (*.wstpk)|*.wstpk", "WStop 密钥包 (*.wstpk)|*.wstpk");
                sfd.FileName = "keystream_extended.wstpk";
                sfd.Title = I18n.T("Step 3/3: Save extracted keystream package (.wstpk)", "第 3 步：保存提取出的密钥包 (.wstpk)");
                if (sfd.ShowDialog() == DialogResult.OK) savePath = sfd.FileName;
            }
            try
            {
                _km = WStopEngine.ExtractKeyFromKnownPlaintext(encPath, origPath, savePath, _km);
                UpdateKeyLabel();
                string msg = I18n.T("Keystream extracted successfully!\n", "密钥流提取成功！\n") + _km.FormatLabel();
                AppendLog(msg.Replace("\n", " "));
                MessageBox.Show(msg, I18n.T("Success", "成功"), MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, I18n.T("Error", "错误"), MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void OnAutoMcaKeyClick(object sender, EventArgs e)
        {
            string folder = null, savePath = null;
            using (FolderBrowserDialog fbd = new FolderBrowserDialog())
            {
                fbd.Description = I18n.T(
                    "Select a folder containing encrypted Minecraft .mca.*.wstop files (ideally 50+ files including >2MB regions)",
                    "选择包含加密 Minecraft .mca.*.wstop 文件的目录（建议含 50 个以上且包含 >2MB 区域文件）");
                if (fbd.ShowDialog() != DialogResult.OK) return;
                folder = fbd.SelectedPath;
            }
            using (SaveFileDialog sfd = new SaveFileDialog())
            {
                sfd.Filter = I18n.T("WStop Key Package (*.wstpk)|*.wstpk", "WStop 密钥包 (*.wstpk)|*.wstpk");
                sfd.FileName = "keystream_64kb.wstpk";
                sfd.Title = I18n.T("Save recovered 64 KB keystream package (.wstpk)", "保存推导出的 64 KB 密钥包 (.wstpk)");
                if (sfd.ShowDialog() == DialogResult.OK) savePath = sfd.FileName;
            }
            try
            {
                _km = WStopEngine.AutoRecover64KFromMcaFolder(folder, savePath, AppendLog);
                UpdateKeyLabel();
                string msg = I18n.T(
                    "64 KB keystream recovered! You can now decrypt all >2 MB and <=64 KB files.\n",
                    "64 KB 密钥流推导成功！现在可直接恢复全部 >2 MB 及 ≤64 KB 文件。\n") + _km.FormatLabel();
                AppendLog(msg.Replace("\n", " "));
                MessageBox.Show(msg, I18n.T("Success", "成功"), MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, I18n.T("Error", "错误"), MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void OnCancelClick(object sender, EventArgs e)
        {
            _cancelRequested = true;
            btnCancel.Enabled = false;
            AppendLog(I18n.T("Cancelling...", "正在取消..."));
        }

        private void OnStartClick(object sender, EventArgs e)
        {
            if (_isRunning) return;
            if (_km == null)
            {
                MessageBox.Show(
                    I18n.T("Please load or extract a keystream first.", "请先加载或提取密钥流。"),
                    I18n.T("No Keystream", "缺少密钥"), MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            string input = txtInput.Text.Trim();
            string output = txtOutput.Text.Trim();
            string inputLp = WStopEngine.ToLongPath(input);
            if (string.IsNullOrEmpty(input) || (!File.Exists(inputLp) && !Directory.Exists(inputLp)))
            {
                MessageBox.Show(
                    I18n.T("Please select a valid encrypted file or folder.", "请先选择有效的加密文件或目录。"),
                    I18n.T("Warning", "提示"), MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (string.IsNullOrEmpty(output))
            {
                MessageBox.Show(
                    I18n.T("Please specify an output folder.", "请指定恢复输出目录。"),
                    I18n.T("Warning", "提示"), MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            _isRunning = true;
            _cancelRequested = false;
            btnStart.Enabled = false;
            btnCancel.Enabled = true;
            progressBar.Value = 0;

            KeyMaterial kmSnap = _km;
            bool copyPlain = chkCopyPlain.Checked;
            bool skipExisting = chkSkipExisting.Checked;

            Thread worker = new Thread(delegate()
            {
                RunJob(input, output, kmSnap, copyPlain, skipExisting);
            });
            worker.IsBackground = true;
            worker.Start();
        }

        private void SetProgressUI(int permille, string statusText)
        {
            if (this.InvokeRequired)
            {
                this.BeginInvoke(new Action<int, string>(SetProgressUI), permille, statusText);
                return;
            }
            if (permille < 0) permille = 0;
            if (permille > 1000) permille = 1000;
            progressBar.Value = permille;
            lblProgress.Text = statusText;
        }

        private void RunJob(string input, string output, KeyMaterial km, bool copyPlain, bool skipExisting)
        {
            Stopwatch sw = Stopwatch.StartNew();
            int okDec = 0, okPlain = 0, skipExist = 0, skipKey = 0, skipOther = 0, errCount = 0;

            try
            {
                List<Tuple<string, string, bool>> tasks = new List<Tuple<string, string, bool>>();
                string inLp = WStopEngine.ToLongPath(input);
                if (File.Exists(inLp))
                {
                    bool isW = input.EndsWith(".wstop", StringComparison.OrdinalIgnoreCase);
                    string outName = isW ? WStopEngine.StripWstopName(Path.GetFileName(input)) : Path.GetFileName(input);
                    tasks.Add(Tuple.Create(inLp, Path.Combine(WStopEngine.ToLongPath(output), outName), isW));
                }
                else
                {
                    if (copyPlain) WStopEngine.EnsureAllDirectories(input, output);
                    string inFull = inLp.TrimEnd('\\');
                    string outBase = WStopEngine.ToLongPath(output).TrimEnd('\\');
                    string outFull = outBase + "\\";
                    string[] files = Directory.GetFiles(inFull, "*", SearchOption.AllDirectories);
                    Array.Sort(files, StringComparer.OrdinalIgnoreCase);
                    for (int i = 0; i < files.Length; i++)
                    {
                        string fFull = WStopEngine.ToLongPath(files[i]);
                        if (fFull.StartsWith(outFull, StringComparison.OrdinalIgnoreCase)) continue;
                        bool isW = fFull.EndsWith(".wstop", StringComparison.OrdinalIgnoreCase);
                        if (!isW && !copyPlain) continue;
                        string rel = fFull.Substring(inFull.Length + 1);
                        string relDir = Path.GetDirectoryName(rel);
                        string outName = isW ? WStopEngine.StripWstopName(Path.GetFileName(rel)) : Path.GetFileName(rel);
                        string dst = string.IsNullOrEmpty(relDir)
                            ? Path.Combine(outBase, outName)
                            : Path.Combine(Path.Combine(outBase, relDir), outName);
                        tasks.Add(Tuple.Create(fFull, dst, isW));
                    }
                }

                bool verbosePerFile = (tasks.Count <= 500);
                AppendLog(string.Format(I18n.T("Found {0:N0} files to process...", "发现 {0:N0} 个待处理文件，开始恢复..."), tasks.Count));
                long totalBytesAll = 0;
                for (int i = 0; i < tasks.Count; i++)
                {
                    long fl = new FileInfo(tasks[i].Item1).Length;
                    totalBytesAll += tasks[i].Item3 ? Math.Max(0, fl - WStopEngine.MarkerLength) : fl;
                }

                long doneBytesBefore = 0;
                long lastUiTick = 0;

                for (int i = 0; i < tasks.Count; i++)
                {
                    if (_cancelRequested) break;
                    string src = tasks[i].Item1;
                    string dst = tasks[i].Item2;
                    bool isW = tasks[i].Item3;
                    string shortName = Path.GetFileName(dst);
                    int fileIdx = i + 1;

                    Action<long, long> prog = delegate(long cur, long tot)
                    {
                        long now = sw.ElapsedMilliseconds;
                        if (now - lastUiTick >= 150 || (tasks.Count <= 20 && cur == tot))
                        {
                            lastUiTick = now;
                            long doneNow = doneBytesBefore + cur;
                            int pm = totalBytesAll > 0 ? (int)((doneNow * 1000L) / totalBytesAll) : 1000;
                            double sec = Math.Max(0.001, now / 1000.0);
                            double mbps = (doneNow / (1024.0 * 1024.0)) / sec;
                            SetProgressUI(pm, string.Format("[{0:N0}/{1:N0}] {2} ({3:F2} / {4:F2} GB, {5:F0} MB/s)",
                                fileIdx, tasks.Count, shortName,
                                doneNow / (1024.0 * 1024.0 * 1024.0), totalBytesAll / (1024.0 * 1024.0 * 1024.0), mbps));
                        }
                    };
                    Func<bool> cancelFn = delegate() { return _cancelRequested; };

                    DecryptResult res = isW
                        ? WStopEngine.DecryptFile(src, dst, km, skipExisting, prog, cancelFn)
                        : WStopEngine.CopyPlainFile(src, dst, skipExisting, prog, cancelFn);

                    doneBytesBefore += Math.Max(0, res.OriginalSize);

                    if (res.Status == DecryptStatus.SuccessFull || res.Status == DecryptStatus.SuccessEmpty)
                    {
                        okDec++;
                        if (verbosePerFile) AppendLog("[OK] " + shortName + " -> " + res.Message);
                    }
                    else if (res.Status == DecryptStatus.CopiedPlain)
                    {
                        okPlain++;
                        if (verbosePerFile) AppendLog("[COPY] " + shortName + " -> " + res.Message);
                    }
                    else if (res.Status == DecryptStatus.SkippedExisting)
                    {
                        skipExist++;
                    }
                    else if (res.Status == DecryptStatus.SkippedNeedsLongerKey)
                    {
                        skipKey++;
                        AppendLog("[NEED-KEY] " + WStopEngine.DisplayPath(src) + " -> " + res.Message);
                    }
                    else if (res.Status == DecryptStatus.Cancelled)
                    {
                        AppendLog(I18n.T("[CANCELLED]", "[已取消]"));
                        break;
                    }
                    else if (res.Status == DecryptStatus.Error)
                    {
                        errCount++;
                        AppendLog("[ERR] " + WStopEngine.DisplayPath(src) + " -> " + res.Message);
                    }
                    else
                    {
                        skipOther++;
                        AppendLog("[SKIP] " + WStopEngine.DisplayPath(src) + " -> " + res.Message);
                    }

                    if (!verbosePerFile && (fileIdx % 5000 == 0))
                    {
                        AppendLog(string.Format(
                            I18n.T("Progress: {0:N0}/{1:N0} (Decrypted={2:N0}, Copied={3:N0}, Skipped={4:N0}, Errors={5})",
                                   "进度: {0:N0}/{1:N0} (已解密={2:N0}, 已复制={3:N0}, 跳过={4:N0}, 错误={5})"),
                            fileIdx, tasks.Count, okDec, okPlain, skipExist + skipKey + skipOther, errCount));
                    }
                }

                sw.Stop();
                string summary = string.Format(
                    I18n.T("Done in {0:F1}s | Decrypted: {1:N0}, Copied: {2:N0}, Existing: {3:N0}, NeedKey: {4}, OtherSkip: {5}, Errors: {6}",
                           "完成！耗时 {0:F1}s | 解密: {1:N0}, 复制原文件: {2:N0}, 增量跳过: {3:N0}, 缺密钥: {4}, 其他跳过: {5}, 错误: {6}"),
                    sw.Elapsed.TotalSeconds, okDec, okPlain, skipExist, skipKey, skipOther, errCount);
                AppendLog(summary);
                SetProgressUI(_cancelRequested ? progressBar.Value : 1000, summary);
            }
            catch (Exception ex)
            {
                AppendLog(I18n.T("Exception: ", "发生异常: ") + ex.Message);
            }
            finally
            {
                this.BeginInvoke(new Action(delegate()
                {
                    _isRunning = false;
                    btnStart.Enabled = true;
                    btnCancel.Enabled = false;
                }));
            }
        }
    }

    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            WStopEngine.EnableLongPaths();

            // Check for --lang en|zh anywhere in args
            List<string> filtered = new List<string>();
            if (args != null)
            {
                for (int i = 0; i < args.Length; i++)
                {
                    if (args[i].Equals("--lang", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                    {
                        string v = args[i + 1].ToLowerInvariant();
                        if (v.StartsWith("zh")) I18n.Current = AppLang.Zh;
                        else if (v.StartsWith("en")) I18n.Current = AppLang.En;
                        i++;
                    }
                    else
                    {
                        filtered.Add(args[i]);
                    }
                }
            }

            KeyMaterial km = WStopEngine.TryLoadInitialKey();
            if (filtered.Count > 0)
            {
                try { Console.OutputEncoding = new UTF8Encoding(false); } catch { }
                return RunCli(filtered.ToArray(), km);
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm(km));
            return 0;
        }

        static int RunCli(string[] args, KeyMaterial km)
        {
            string cmd = args[0].ToLowerInvariant();
            if (cmd == "--help" || cmd == "-h" || cmd == "/?")
            {
                Console.WriteLine("WStopDecryptor v1.2 (GUI + CLI, English / Chinese)");
                Console.WriteLine("  (no arguments)                                                        Launch GUI");
                Console.WriteLine("  --extract-key <enc.wstop> <orig_file> <out.wstpk>                     Extract keystream from known-plaintext pair");
                Console.WriteLine("  --auto-mca-key <mca_folder> <out.wstpk>                               Auto-recover 64 KB keystream from .mca.*.wstop files");
                Console.WriteLine("  --decrypt <input_file_or_dir> <out_dir> --key <file.wstpk>            Decrypt file or folder");
                Console.WriteLine("            [--copy-plain] [--skip-existing] [--lang en|zh]");
                return 0;
            }

            if (cmd == "--extract-key" && args.Length >= 4)
            {
                KeyMaterial extracted = WStopEngine.ExtractKeyFromKnownPlaintext(args[1], args[2], args[3], km);
                Console.WriteLine("OK: " + extracted.FormatLabel() + " -> " + args[3]);
                return 0;
            }

            if (cmd == "--auto-mca-key" && args.Length >= 3)
            {
                KeyMaterial recovered = WStopEngine.AutoRecover64KFromMcaFolder(args[1], args[2], Console.WriteLine);
                Console.WriteLine("OK: " + recovered.FormatLabel() + " -> " + args[2]);
                return 0;
            }

            if (cmd == "--decrypt" && args.Length >= 3)
            {
                string input = args[1];
                string output = args[2];
                bool copyPlain = false;
                bool skipExisting = false;
                for (int i = 3; i < args.Length; i++)
                {
                    if (args[i] == "--key" && i + 1 < args.Length)
                    {
                        km = WStopEngine.LoadExternalKeyFile(args[i + 1], km != null ? km.Marker265 : null);
                        i++;
                    }
                    else if (args[i] == "--copy-plain") copyPlain = true;
                    else if (args[i] == "--skip-existing") skipExisting = true;
                }

                if (km == null)
                {
                    Console.WriteLine(I18n.T(
                        "Error: No keystream loaded. Pass --key <file.wstpk> or place a .wstpk next to WStopDecryptor.exe.",
                        "错误：未加载密钥流。请指定 --key <file.wstpk> 或将 .wstpk 放在程序同目录。"));
                    return 1;
                }

                Console.WriteLine("Key: " + km.FormatLabel());
                Console.WriteLine("Options: copyPlain=" + copyPlain + ", skipExisting=" + skipExisting);
                Stopwatch sw = Stopwatch.StartNew();

                string inLp = WStopEngine.ToLongPath(input);
                if (File.Exists(inLp))
                {
                    bool isW = input.EndsWith(".wstop", StringComparison.OrdinalIgnoreCase);
                    string outName = isW ? WStopEngine.StripWstopName(Path.GetFileName(input)) : Path.GetFileName(input);
                    string dst = Directory.Exists(WStopEngine.ToLongPath(output)) || output.EndsWith("\\") || output.EndsWith("/")
                        ? Path.Combine(output, outName)
                        : (Path.HasExtension(output) ? output : Path.Combine(output, outName));

                    long lastPrint = -1;
                    Action<long, long> prog = delegate(long cur, long tot)
                    {
                        long pct = tot > 0 ? (cur * 100L) / tot : 100;
                        if (pct >= lastPrint + 10 || cur == tot)
                        {
                            lastPrint = pct;
                            Console.WriteLine(string.Format("  Progress: {0,3}% ({1:F1} / {2:F1} MB) [{3:F1}s]",
                                pct, cur / (1024.0 * 1024.0), tot / (1024.0 * 1024.0), sw.Elapsed.TotalSeconds));
                        }
                    };
                    DecryptResult res = isW
                        ? WStopEngine.DecryptFile(input, dst, km, skipExisting, prog, null)
                        : WStopEngine.CopyPlainFile(input, dst, skipExisting, prog, null);
                    Console.WriteLine(string.Format("[{0}] {1} -> {2}", res.Status, res.OutputPath, res.Message));
                    return (res.Status == DecryptStatus.SuccessFull || res.Status == DecryptStatus.SuccessEmpty || res.Status == DecryptStatus.CopiedPlain || res.Status == DecryptStatus.SkippedExisting) ? 0 : 2;
                }
                else if (Directory.Exists(inLp))
                {
                    if (copyPlain) WStopEngine.EnsureAllDirectories(input, output);
                    string inFull = inLp.TrimEnd('\\');
                    string outBase = WStopEngine.ToLongPath(output).TrimEnd('\\');
                    string outFull = outBase + "\\";
                    string[] files = Directory.GetFiles(inFull, "*", SearchOption.AllDirectories);
                    Array.Sort(files, StringComparer.OrdinalIgnoreCase);

                    long totalBytes = 0;
                    List<Tuple<string, string, bool>> tasks = new List<Tuple<string, string, bool>>(files.Length);
                    for (int i = 0; i < files.Length; i++)
                    {
                        string fFull = WStopEngine.ToLongPath(files[i]);
                        if (fFull.StartsWith(outFull, StringComparison.OrdinalIgnoreCase)) continue;
                        bool isW = fFull.EndsWith(".wstop", StringComparison.OrdinalIgnoreCase);
                        if (!isW && !copyPlain) continue;
                        string rel = fFull.Substring(inFull.Length + 1);
                        string relDir = Path.GetDirectoryName(rel);
                        string outName = isW ? WStopEngine.StripWstopName(Path.GetFileName(rel)) : Path.GetFileName(rel);
                        string dst = string.IsNullOrEmpty(relDir)
                            ? Path.Combine(outBase, outName)
                            : Path.Combine(Path.Combine(outBase, relDir), outName);
                        long fl = new FileInfo(fFull).Length;
                        totalBytes += isW ? Math.Max(0, fl - WStopEngine.MarkerLength) : fl;
                        tasks.Add(Tuple.Create(fFull, dst, isW));
                    }

                    Console.WriteLine(string.Format("Total tasks: {0:N0} files ({1:F2} GB)", tasks.Count, totalBytes / (1024.0 * 1024.0 * 1024.0)));
                    int okDec = 0, okPlain = 0, skipExist = 0, skipKey = 0, skipOther = 0, err = 0;
                    long doneBytes = 0;
                    long lastPct = -1;

                    for (int i = 0; i < tasks.Count; i++)
                    {
                        string src = tasks[i].Item1;
                        string dst = tasks[i].Item2;
                        bool isW = tasks[i].Item3;

                        DecryptResult res = isW
                            ? WStopEngine.DecryptFile(src, dst, km, skipExisting, null, null)
                            : WStopEngine.CopyPlainFile(src, dst, skipExisting, null, null);

                        doneBytes += Math.Max(0, res.OriginalSize);
                        if (res.Status == DecryptStatus.SuccessFull || res.Status == DecryptStatus.SuccessEmpty) okDec++;
                        else if (res.Status == DecryptStatus.CopiedPlain) okPlain++;
                        else if (res.Status == DecryptStatus.SkippedExisting) skipExist++;
                        else if (res.Status == DecryptStatus.SkippedNeedsLongerKey) { skipKey++; Console.WriteLine("[NEED-KEY] " + WStopEngine.DisplayPath(src) + " -> " + res.Message); }
                        else if (res.Status == DecryptStatus.Error) { err++; Console.WriteLine("[ERR] " + WStopEngine.DisplayPath(src) + " -> " + res.Message); }
                        else { skipOther++; Console.WriteLine("[SKIP] " + WStopEngine.DisplayPath(src) + " -> " + res.Message); }

                        long pct = totalBytes > 0 ? (doneBytes * 100L) / totalBytes : 100;
                        if (pct >= lastPct + 10 || i == tasks.Count - 1)
                        {
                            lastPct = pct;
                            double mbps = (doneBytes / (1024.0 * 1024.0)) / Math.Max(0.001, sw.Elapsed.TotalSeconds);
                            Console.WriteLine(string.Format("  [{0,3}%] {1:N0}/{2:N0} files | {3:F2}/{4:F2} GB | {5:F0} MB/s | {6:F1}s",
                                pct, i + 1, tasks.Count,
                                doneBytes / (1024.0 * 1024.0 * 1024.0), totalBytes / (1024.0 * 1024.0 * 1024.0),
                                mbps, sw.Elapsed.TotalSeconds));
                        }
                    }
                    sw.Stop();
                    Console.WriteLine(string.Format("DONE in {0:F1}s | Decrypted={1:N0}, CopiedPlain={2:N0}, SkipExist={3:N0}, NeedKey={4}, OtherSkip={5}, Error={6}",
                        sw.Elapsed.TotalSeconds, okDec, okPlain, skipExist, skipKey, skipOther, err));
                    return (err == 0 && skipKey == 0) ? 0 : 2;
                }
                Console.WriteLine("Input path not found: " + input);
                return 1;
            }

            Console.WriteLine("Unknown arguments. Use --help.");
            return 1;
        }
    }
}
