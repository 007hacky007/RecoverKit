using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.Folder;
using RecoverKit.Core.Formats;
using Xunit;

namespace RecoverKit.Tests;

public sealed class TesterFeedbackTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "rk-feedback-" + Guid.NewGuid().ToString("N"));

    public TesterFeedbackTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true); }
        catch (IOException) { }
    }

    [Fact]
    public void FolderScanDeduplicatesMultiVolumeParts()
    {
        string[] files =
        [
            "backup.7z.001", "backup.7z.002", "backup.7z.003",
            "split.zip.001", "split.zip.002",
            "spanned.z01", "spanned.z02", "spanned.zip",
            "archive.part1.rar", "archive.part2.rar", "archive.part3.rar",
            "old.rar", "old.r00", "old.r01",
            "single.zip",
        ];
        foreach (var f in files) File.WriteAllBytes(Path.Combine(_dir, f), [1, 2, 3]);

        var detected = new List<string>();
        var queue = FolderQueue.Scan(_dir, path =>
        {
            detected.Add(Path.GetFileName(path));
            return new Detection { FilePath = path, TypeName = "Test" };
        }, CancellationToken.None, useCache: false);

        Assert.Equal(6, queue.Items.Count);
        Assert.Contains("backup.7z.001", detected);
        Assert.Contains("split.zip.001", detected);
        Assert.Contains("spanned.zip", detected);
        Assert.Contains("archive.part1.rar", detected);
        Assert.Contains("old.rar", detected);
        Assert.Contains("single.zip", detected);
        Assert.DoesNotContain("backup.7z.002", detected);
        Assert.DoesNotContain("spanned.z01", detected);
        Assert.DoesNotContain("archive.part2.rar", detected);
        Assert.DoesNotContain("old.r00", detected);
    }

    [Fact]
    public void FolderScanCacheReusesUnchangedFilesAndRedetectsChanged()
    {
        string fileA = Path.Combine(_dir, "a.zip");
        string fileB = Path.Combine(_dir, "b.zip");
        File.WriteAllBytes(fileA, [1, 2, 3]);
        File.WriteAllBytes(fileB, [4, 5, 6]);

        int detectCalls = 0;
        var q1 = FolderQueue.Scan(_dir, path =>
        {
            detectCalls++;
            return new Detection { FilePath = path, TypeName = "ZIP archive" };
        }, CancellationToken.None, useCache: true);
        Assert.Equal(2, detectCalls);
        Assert.Equal(2, q1.Items.Count);

        detectCalls = 0;
        var q2 = FolderQueue.Scan(_dir, path =>
        {
            detectCalls++;
            return new Detection { FilePath = path, TypeName = "ZIP archive" };
        }, CancellationToken.None, useCache: true);
        Assert.Equal(0, detectCalls);
        Assert.Equal(2, q2.Items.Count);

        // Modify fileB -> only fileB should be re-detected
        File.WriteAllBytes(fileB, [4, 5, 6, 7, 8]);
        File.SetLastWriteTimeUtc(fileB, DateTime.UtcNow.AddSeconds(5));
        detectCalls = 0;
        FolderQueue.Scan(_dir, path =>
        {
            detectCalls++;
            return new Detection { FilePath = path, TypeName = "ZIP archive" };
        }, CancellationToken.None, useCache: true);
        Assert.Equal(1, detectCalls);
    }

    [Fact]
    public void WordlistDataFilesCachesAndInvalidatesOnDirectoryChange()
    {
        string wlDir = Path.Combine(_dir, "wordlists");
        Directory.CreateDirectory(wlDir);
        string w1 = Path.Combine(wlDir, "one.txt");
        File.WriteAllText(w1, "alpha\nbeta\n");

        var first = WordlistLibrary.DataFiles(wlDir).ToList();
        Assert.Single(first);

        var second = WordlistLibrary.DataFiles(wlDir).ToList();
        Assert.Single(second);

        string w2 = Path.Combine(wlDir, "two.txt");
        File.WriteAllText(w2, "gamma\n");
        Directory.SetLastWriteTimeUtc(wlDir, DateTime.UtcNow.AddSeconds(5));

        var third = WordlistLibrary.DataFiles(wlDir).ToList();
        Assert.Equal(2, third.Count);
    }

    [Fact]
    public async Task CandidatePreviewGeneratesFirstAndSampledForDictionaryAndMask()
    {
        string dictPath = Path.Combine(_dir, "dict.txt");
        var lines = Enumerable.Range(0, 5000).Select(i => $"word_{i:D4}");
        await File.WriteAllLinesAsync(dictPath, lines);

        var target = new HashTarget
        {
            FormatId = "ZIPC",
            FormatName = "ZIP",
            Protection = "ZipCrypto",
            Modes = [17200],
            HashLines = "$pkzip2$1*1*2*0*1*1*0*0*0*0*0*0*0*0*$/pkzip2$",
        };
        var ctx = new PlannerContext { DataPath = _dir };

        var dictSpec = new AttackSpec { Kind = AttackKind.Dictionary, Rules = RulesPreset.AsIs };
        dictSpec.Dictionaries[0] = dictPath;

        var firstDict = await CandidatePreview.FirstAsync(dictSpec, target, ctx, tool: null, count: 100);
        Assert.Equal(100, firstDict.Count);
        Assert.Equal("word_0000", firstDict[0]);

        var sampledDict = await CandidatePreview.SampledAsync(dictSpec, target, ctx, tool: null, count: 100);
        Assert.True(sampledDict.Count > 50);
        Assert.Contains(sampledDict, w => int.Parse(w["word_".Length..]) > 2000);

        var maskSpec = new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "?d?d?d?d", MinLength = 4, MaxLength = 4 };
        var firstMask = await CandidatePreview.FirstAsync(maskSpec, target, ctx, tool: null, count: 50);
        Assert.Equal(50, firstMask.Count);

        var sampledMask = await CandidatePreview.SampledAsync(maskSpec, target, ctx, tool: null, count: 50);
        Assert.Equal(50, sampledMask.Count);
        Assert.NotEqual(firstMask[^1], sampledMask[^1]);
    }

    [Fact]
    public void OversizedWinZipAesUsesEmptyBodyForHashcatAndConfirmsFullHmac()
    {
        // Build a minimal valid WinZip AES-256 ZIP entry with > 4096 bytes of encrypted body.
        byte[] plain = new byte[5000];
        RandomNumberGenerator.Fill(plain);
        byte[] password = Encoding.UTF8.GetBytes("secret-aes-pw");
        byte[] salt = new byte[16];
        RandomNumberGenerator.Fill(salt);

        byte[] derived = Rfc2898DeriveBytes.Pbkdf2(password, salt, 1000, HashAlgorithmName.SHA1, 32 * 2 + 2);
        byte[] pv = derived[64..66];
        byte[] hmacKey = derived[32..64];
        byte[] auth = HMACSHA1.HashData(hmacKey, plain)[..10];

        byte[] entryData = [.. salt, .. pv, .. plain, .. auth];
        byte[] zipBytes = BuildSingleWinZipAesZip("big.bin", aesStrength: 3, entryData);
        string zipPath = Path.Combine(_dir, "big-aes.zip");
        File.WriteAllBytes(zipPath, zipBytes);

        var det = FormatDetector.Detect(zipPath);
        Assert.NotNull(det.Target);
        Assert.Equal(13600, det.Target!.Modes[0]);
        Assert.Contains("*0**", det.Target.HashLines);
        Assert.NotNull(det.Target.FullHashLines);
        Assert.NotNull(det.Target.ConfirmPassword);
        Assert.True(det.Target.ConfirmPassword!(password));
        Assert.False(det.Target.ConfirmPassword!("wrong-password"u8.ToArray()));
    }

    private static byte[] BuildSingleWinZipAesZip(string name, byte aesStrength, byte[] entryData)
    {
        byte[] nameBytes = Encoding.UTF8.GetBytes(name);
        // WinZip AES extra field (0x9901): id(2) + size(2=7) + ver(2=2) + vendor("AE") + strength(1) + method(2=0)
        byte[] extra = [0x01, 0x99, 0x07, 0x00, 0x02, 0x00, (byte)'A', (byte)'E', aesStrength, 0x00, 0x00];

        using var ms = new MemoryStream();
        using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);

        // Local file header
        long localOffset = ms.Position;
        bw.Write(0x04034B50u);
        bw.Write((ushort)51); // version needed
        bw.Write((ushort)1);  // encrypted
        bw.Write((ushort)99); // WinZip AES method
        bw.Write((ushort)0);  // time
        bw.Write((ushort)0);  // date
        bw.Write(0u);         // crc
        bw.Write((uint)entryData.Length);
        bw.Write((uint)entryData.Length);
        bw.Write((ushort)nameBytes.Length);
        bw.Write((ushort)extra.Length);
        bw.Write(nameBytes);
        bw.Write(extra);
        bw.Write(entryData);

        // Central directory header
        long cdOffset = ms.Position;
        bw.Write(0x02014B50u);
        bw.Write((ushort)51);
        bw.Write((ushort)51);
        bw.Write((ushort)1);
        bw.Write((ushort)99);
        bw.Write((ushort)0);
        bw.Write((ushort)0);
        bw.Write(0u);
        bw.Write((uint)entryData.Length);
        bw.Write((uint)entryData.Length);
        bw.Write((ushort)nameBytes.Length);
        bw.Write((ushort)extra.Length);
        bw.Write((ushort)0); // comment len
        bw.Write((ushort)0); // disk start
        bw.Write((ushort)0); // internal attr
        bw.Write(0u);        // external attr
        bw.Write((uint)localOffset);
        bw.Write(nameBytes);
        bw.Write(extra);

        long cdSize = ms.Position - cdOffset;
        // EOCD
        bw.Write(0x06054B50u);
        bw.Write((ushort)0);
        bw.Write((ushort)0);
        bw.Write((ushort)1);
        bw.Write((ushort)1);
        bw.Write((uint)cdSize);
        bw.Write((uint)cdOffset);
        bw.Write((ushort)0);
        bw.Flush();
        return ms.ToArray();
    }
}
