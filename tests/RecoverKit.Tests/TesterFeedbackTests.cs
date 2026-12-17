using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using RecoverKit.Core;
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
    public void MediumWinZipAesKeepsFullBodyAndOversizedUsesCpuConfirmation()
    {
        byte[] password = Encoding.UTF8.GetBytes("secret-aes-pw");
        byte[] salt = new byte[16];
        RandomNumberGenerator.Fill(salt);
        byte[] derived = Rfc2898DeriveBytes.Pbkdf2(password, salt, 1000, HashAlgorithmName.SHA1, 32 * 2 + 2);
        byte[] pv = derived[64..66];
        byte[] hmacKey = derived[32..64];

        // 5 KB entry (<= 4 MiB): must keep full body so hashcat -m 13600 computes matching HMAC.
        byte[] mediumPlain = new byte[5000];
        RandomNumberGenerator.Fill(mediumPlain);
        byte[] mediumAuth = HMACSHA1.HashData(hmacKey, mediumPlain)[..10];
        string mediumPath = Path.Combine(_dir, "medium-aes.zip");
        File.WriteAllBytes(mediumPath, BuildSingleWinZipAesZip("medium.bin", 3, [.. salt, .. pv, .. mediumPlain, .. mediumAuth]));

        var mediumDet = FormatDetector.Detect(mediumPath);
        Assert.NotNull(mediumDet.Target);
        Assert.Equal(13600, mediumDet.Target!.Modes[0]);
        Assert.DoesNotContain("*0**", mediumDet.Target.HashLines);
        Assert.Null(mediumDet.Target.FullHashLines);
        Assert.Null(mediumDet.Target.ConfirmPassword);

        // > 4 MiB entry: bounded hash line + FullHashLines + ConfirmPassword for CPU engine.
        byte[] bigPlain = new byte[ZipExtractor.WinZipAesHashcatMaxBody + 64];
        RandomNumberGenerator.Fill(bigPlain);
        byte[] bigAuth = HMACSHA1.HashData(hmacKey, bigPlain)[..10];
        string bigPath = Path.Combine(_dir, "big-aes.zip");
        File.WriteAllBytes(bigPath, BuildSingleWinZipAesZip("big.bin", 3, [.. salt, .. pv, .. bigPlain, .. bigAuth]));

        var bigDet = FormatDetector.Detect(bigPath);
        Assert.NotNull(bigDet.Target);
        Assert.Equal(13600, bigDet.Target!.Modes[0]);
        Assert.Contains("*0**", bigDet.Target.HashLines);
        Assert.NotNull(bigDet.Target.FullHashLines);
        Assert.NotNull(bigDet.Target.ConfirmPassword);
        Assert.True(bigDet.Target.ConfirmPassword!(password));
        Assert.False(bigDet.Target.ConfirmPassword!("wrong-password"u8.ToArray()));
    }

    [Fact]
    public async Task OversizedWinZipAesRecoversPasswordViaCpuDictionary()
    {
        byte[] password = Encoding.UTF8.GetBytes("secret-aes-pw");
        byte[] salt = new byte[16];
        RandomNumberGenerator.Fill(salt);
        byte[] derived = Rfc2898DeriveBytes.Pbkdf2(password, salt, 1000, HashAlgorithmName.SHA1, 32 * 2 + 2);
        byte[] pv = derived[64..66];
        byte[] hmacKey = derived[32..64];
        byte[] bigPlain = new byte[ZipExtractor.WinZipAesHashcatMaxBody + 64];
        RandomNumberGenerator.Fill(bigPlain);
        byte[] bigAuth = HMACSHA1.HashData(hmacKey, bigPlain)[..10];

        string bigPath = Path.Combine(_dir, "oversized-crack.zip");
        File.WriteAllBytes(bigPath, BuildSingleWinZipAesZip("big.bin", 3, [.. salt, .. pv, .. bigPlain, .. bigAuth]));
        var det = FormatDetector.Detect(bigPath);
        Assert.NotNull(det.Target);

        string dictPath = Path.Combine(_dir, "pw.txt");
        await File.WriteAllLinesAsync(dictPath, ["wrong1", "secret-aes-pw", "wrong2"]);

        var settings = new RecoverKit.Core.Settings
        {
            DataPath = _dir,
            SessionsDir = Path.Combine(_dir, "sessions"),
            DontUsePasswordCache = true,
            UseNativeCpuEngine = true,
        };
        Directory.CreateDirectory(settings.SessionsDir);

        var session = new RecoverKit.Core.RecoverySession(hashcat: null, settings);
        var spec = new AttackSpec { Kind = AttackKind.Dictionary, Rules = RulesPreset.AsIs };
        spec.Dictionaries[0] = dictPath;

        var res = await session.RunAsync(det.Target!, bigPath, [spec], resume: null, CancellationToken.None);
        Assert.Equal(RecoverKit.Core.SessionOutcome.Found, res.Outcome);
        Assert.Equal(["secret-aes-pw"], res.Passwords);
    }

    /// <summary>The data of a WinZip AES-256 entry: salt, password verifier, "encrypted" body and authentication code.</summary>
    private static byte[] AesEntry(string password, byte[] salt, int bodyLength)
    {
        byte[] derived = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, 1000, HashAlgorithmName.SHA1, 32 * 2 + 2);
        byte[] body = new byte[bodyLength];
        RandomNumberGenerator.Fill(body);
        byte[] auth = HMACSHA1.HashData(derived[32..64], body)[..10];
        return [.. salt, .. derived[64..66], .. body, .. auth];
    }

    [Fact]
    public async Task OversizedWinZipAesRunsWithoutHashcatWhenThePasswordCacheIsOn()
    {
        byte[] salt = new byte[16];
        RandomNumberGenerator.Fill(salt);
        string path = Path.Combine(_dir, "oversized-cache.zip");
        File.WriteAllBytes(path, BuildSingleWinZipAesZip("big.bin", 3, AesEntry("secret-aes-pw", salt, ZipExtractor.WinZipAesHashcatMaxBody + 64)));
        var det = FormatDetector.Detect(path);
        Assert.NotNull(det.Target?.FullHashLines);
        string dictPath = Path.Combine(_dir, "pw-cache.txt");
        await File.WriteAllLinesAsync(dictPath, ["wrong1", "secret-aes-pw"]);
        var settings = new RecoverKit.Core.Settings
        {
            DataPath = _dir,
            SessionsDir = Path.Combine(_dir, "sessions-cache"),
            DontUsePasswordCache = false,   // there is no hashcat to read the cache with: the lookup must be skipped, not throw
            UseNativeCpuEngine = true,
            PotfilePath = Path.Combine(_dir, "test.potfile"),
        };
        Directory.CreateDirectory(settings.SessionsDir);
        var spec = new AttackSpec { Kind = AttackKind.Dictionary, Rules = RulesPreset.AsIs };
        spec.Dictionaries[0] = dictPath;
        var res = await new RecoverKit.Core.RecoverySession(hashcat: null, settings).RunAsync(det.Target!, path, [spec], resume: null, CancellationToken.None);
        Assert.Equal(RecoverKit.Core.SessionOutcome.Found, res.Outcome);
        Assert.Equal(["secret-aes-pw"], res.Passwords);
        // The found password went to the test's own password cache.
        Assert.True(File.Exists(settings.PotfilePath) && new FileInfo(settings.PotfilePath).Length > 0);
    }

    [Fact]
    public void ContinuedFolderRunAttacksWinZipAesFilesThatVersion112OnlyGaveAPlaceholderAgain()
    {
        // 1.12.0 gave hashcat "$zip2$*...*0**<auth>*$/zip2$" for every entry over 4 KiB and stored the key of that target.
        static string Placeholder(string fullLine)
        {
            var f = fullLine.Split('*');
            f[6] = "0";
            f[7] = "";
            return string.Join('*', f);
        }
        HashTarget Make(string name, int body)
        {
            byte[] salt = new byte[16];
            RandomNumberGenerator.Fill(salt);
            string path = Path.Combine(_dir, name);
            File.WriteAllBytes(path, BuildSingleWinZipAesZip("e.bin", 3, AesEntry("pw-" + name, salt, body)));
            return FormatDetector.Detect(path).Target!;
        }
        var medium = Make("medium.zip", 5000);                                          // now hashcat gets the whole entry
        var large = Make("large.zip", ZipExtractor.WinZipAesHashcatMaxBody + 64);       // now the CPU engine checks it
        var small = Make("small.zip", 3000);                                            // unchanged since 1.12.0
        Assert.Null(medium.FullHashLines);
        Assert.NotNull(large.FullHashLines);
        string Old(HashTarget t) => SessionState.KeyFor(new HashTarget
        {
            FormatId = t.FormatId, FormatName = t.FormatName, Protection = t.Protection, Modes = t.Modes,
            HashLines = Placeholder(t.FullHashLines ?? t.HashLines),
        });

        var q = new FolderQueue
        {
            Folder = _dir,
            Items =
            [
                new() { Path = Path.Combine(_dir, "large.zip"), State = FolderItemState.NotFound, FileKey = Old(large) },
                new() { Path = Path.Combine(_dir, "medium.zip"), State = FolderItemState.AlreadyTried, FileKey = Old(medium) },
                new() { Path = Path.Combine(_dir, "small.zip"), State = FolderItemState.NotFound, FileKey = SessionState.KeyFor(small) },
            ],
            Position = 3,
        };
        var reset = q.ResetChangedTargets(p => FormatDetector.Detect(p).Target);

        Assert.Equal(["large.zip", "medium.zip"], reset.Select(i => Path.GetFileName(i.Path)));
        Assert.Equal(SessionState.KeyFor(large), q.Items[0].FileKey);
        Assert.Equal(SessionState.KeyFor(medium), q.Items[1].FileKey);
        Assert.Equal(FolderItemState.NotFound, q.Items[2].State);
        Assert.Same(q.Items[0], q.Next());
    }

    [Fact]
    public void FolderBatcherPreventsSameSaltConflictsAndDeduplicatesIdenticalHashes()
    {
        static HashTarget Rar3(string saltHex, string crcHex) => new()
        {
            FormatId = "RAR3",
            FormatName = "RAR 3.x archive",
            Protection = "AES-128",
            Modes = [23800],
            HashLines = $"$RAR3$*1*{saltHex}*{crcHex}*32*13*1*eb47b1abe17a1a75*33",
            MaxPasswordLength = 128,
            Utf16Password = true,
        };

        var r1 = Rar3("ad56eb40219c9da2", "834064ce");
        var r1Copy = Rar3("ad56eb40219c9da2", "834064ce");
        var r1SameSaltDiffCrc = Rar3("ad56eb40219c9da2", "11111111");
        var r2DiffSalt = Rar3("1111111111111111", "22222222");

        var batcher = new FolderBatcher(r1);
        // Identical hash is allowed and deduplicated
        Assert.True(batcher.TryAdd(r1Copy));
        // Distinct hash with same salt MUST be rejected so hashcat 23800 does not fail
        Assert.False(batcher.TryAdd(r1SameSaltDiffCrc));
        // Distinct hash with different salt is allowed
        Assert.True(batcher.TryAdd(r2DiffSalt));

        var built = batcher.BuildTarget(3);
        var lines = built.HashLines.Split('\n');
        Assert.Equal(2, lines.Length);
        Assert.Equal(r1.HashLines, lines[0]);
        Assert.Equal(r2DiffSalt.HashLines, lines[1]);

        // Office targets with ConfirmPassword (9400/9500/9600) must NOT be batched because OutfileConfirmer stops on first hit
        var office = new HashTarget
        {
            FormatId = "OF13",
            FormatName = "Office",
            Protection = "AES",
            Modes = [9600],
            HashLines = "$office$*2013*100000*256*16*00*11*22",
            ConfirmPassword = _ => true,
        };
        Assert.False(FolderBatcher.CanBatch(office));

        // Same-salt checks on other embedded-salt formats
        var pdf6a = new HashTarget { FormatId = "PDF6", FormatName = "PDF", Protection = "AES", Modes = [10700], HashLines = "$pdf$5*6*256*-1028*1*16*aaaa*127*1111" };
        var pdf6bSameSalt = new HashTarget { FormatId = "PDF6", FormatName = "PDF", Protection = "AES", Modes = [10700], HashLines = "$pdf$5*6*256*-1028*1*16*aaaa*127*2222" };
        Assert.False(new FolderBatcher(pdf6a).TryAdd(pdf6bSameSalt));

        var wzA = new HashTarget { FormatId = "WZAE", FormatName = "WinZip", Protection = "AES", Modes = [13600], HashLines = "$zip2$*0*3*0*salt1*pv*1*aa*auth1*$/zip2$" };
        var wzBSameSalt = new HashTarget { FormatId = "WZAE", FormatName = "WinZip", Protection = "AES", Modes = [13600], HashLines = "$zip2$*0*3*0*salt1*pv*1*bb*auth2*$/zip2$" };
        Assert.False(new FolderBatcher(wzA).TryAdd(wzBSameSalt));
    }

    [Fact]
    public void AdvancePositionToNextPendingDoesNotSkipIntermediateItems()
    {
        var queue = new FolderQueue
        {
            Folder = _dir,
            Items =
            [
                new FolderItem { Path = "a.zip", State = FolderItemState.Found },
                new FolderItem { Path = "b.pdf", State = FolderItemState.Pending },
                new FolderItem { Path = "c.zip", State = FolderItemState.Found },
            ],
            Position = 3,
        };
        FolderBatcher.AdvancePositionToNextPending(queue, 0);
        Assert.Equal(1, queue.Position);
        Assert.Equal("b.pdf", queue.Next()!.Path);
    }

    [Fact]
    public void AdvancePositionToNextPendingNeverMovesBackBeforeTheCurrentItem()
    {
        var queue = new FolderQueue
        {
            Folder = _dir,
            Items =
            [
                new FolderItem { Path = "a.zip", State = FolderItemState.Pending },   // left pending earlier, behind the run
                new FolderItem { Path = "b.zip", State = FolderItemState.Found },
                new FolderItem { Path = "c.zip", State = FolderItemState.Pending },
            ],
            Position = 1,
        };
        FolderBatcher.AdvancePositionToNextPending(queue, 1);
        Assert.Equal(2, queue.Position);
        queue.Items[2].State = FolderItemState.Found;
        FolderBatcher.AdvancePositionToNextPending(queue, 1);
        Assert.Equal(3, queue.Position);
    }

    private static HashTarget Target(string formatId, int mode, string line, bool fullLines = false) => new()
    {
        FormatId = formatId,
        FormatName = formatId,
        Protection = "test",
        Modes = [mode],
        HashLines = line,
        FullHashLines = fullLines ? line + "-full" : null,
    };

    [Theory]
    [InlineData("972K", 9710)]
    [InlineData("XP03", 9810)]
    [InlineData("PDF2", 10410)]
    public void KeySearchFormatsAreNeverBatched(string formatId, int mode)
    {
        // Key search uses only the first hash line and one key cache entry per document.
        var t = Target(formatId, mode, "$oldoffice$0*aa*bb*cc");
        Assert.True(KeySearch.Supports(t));
        Assert.False(FolderBatcher.CanBatch(t));
        Assert.False(FolderBatcher.CanPair(t, t));
    }

    [Fact]
    public void OversizedTargetsAreNotBatchedAndHaveTheirOwnSessionKey()
    {
        var plain = Target("WZAE", 13600, "$zip2$*0*3*0*aa*bb*0**cc*$/zip2$");
        var oversized = Target("WZAE", 13600, "$zip2$*0*3*0*aa*bb*0**cc*$/zip2$", fullLines: true);
        Assert.True(FolderBatcher.CanBatch(plain));
        Assert.False(FolderBatcher.CanBatch(oversized));
        // v1.12.0 recorded every step of the placeholder line as exhausted; that history must not apply to the CPU-checked target.
        Assert.NotEqual(SessionState.KeyFor(plain), SessionState.KeyFor(oversized));
        Assert.Equal(SessionState.KeyFor(oversized), SessionState.KeyFor(Target("WZAE", 13600, plain.HashLines, fullLines: true)));
    }

    [Fact]
    public void SevenZipHasNoSaltKeyAndOnlyTheKnownConflictModesAreKeyed()
    {
        Assert.Null(FolderBatcher.SaltKey(11600, "$7z$0$19$0$$8$1122334455667788$2$3$4$5$6"));
        Assert.Equal("ad56eb40219c9da2", FolderBatcher.SaltKey(23800, "$RAR3$*1*ad56eb40219c9da2*834064ce*32*13*1*aa*33"));
        Assert.Equal("ad56eb40219c9da2", FolderBatcher.SaltKey(23700, "$RAR3$*1*ad56eb40219c9da2*834064ce*32*13*1*aa*33"));
        Assert.Equal("00112233", FolderBatcher.SaltKey(13000, "$rar5$16$00112233$15$iv$8$check"));
        Assert.Equal("salt1", FolderBatcher.SaltKey(13600, "$zip2$*0*3*0*salt1*pv*1*aa*auth1*$/zip2$"));
        Assert.Null(FolderBatcher.SaltKey(17200, "$pkzip2$1*1*2*0*1*1*0*0*0*0*0*0*0*0*$/pkzip2$"));
    }

    [Fact]
    public void CanAddMatchesTryAddAndChangesNothing()
    {
        static HashTarget Wz(string salt, string body) => Target("WZAE", 13600, $"$zip2$*0*3*0*{salt}*pv*1*{body}*auth*$/zip2$");
        var batcher = new FolderBatcher(Wz("salt1", "aa"));
        Assert.True(batcher.CanAdd(Wz("salt2", "bb")));
        Assert.True(batcher.CanAdd(Wz("salt2", "bb")));   // still true: nothing was added
        Assert.True(batcher.CanAdd(Wz("salt1", "aa")));   // the same hash again is a duplicate, not a conflict
        Assert.False(batcher.CanAdd(Wz("salt1", "cc")));  // same salt, different hash
        Assert.True(batcher.TryAdd(Wz("salt2", "bb")));
        Assert.False(batcher.CanAdd(Wz("salt2", "dd")));
        Assert.Equal(2, batcher.BuildTarget(2).HashLines.Split('\n').Length);
    }

    [Fact]
    public void FolderScanCacheWithoutOrWithAnOldVersionIsDiscarded()
    {
        string file = Path.Combine(_dir, "a.zip");
        File.WriteAllBytes(file, [1, 2, 3]);
        string cachePath = FolderScanCache.CachePathFor(_dir);
        Directory.CreateDirectory(Path.GetDirectoryName(cachePath)!);
        try
        {
            var info = new FileInfo(file);
            string entry = "{\"Size\":" + info.Length + ",\"ModifiedUtc\":\"" + info.LastWriteTimeUtc.ToString("O") + "\",\"State\":\"Pending\",\"Format\":\"stale\",\"FileKey\":\"stale\"}";
            // A cache of an older version: no Version property.
            File.WriteAllText(cachePath, "{\"Entries\":{" + System.Text.Json.JsonSerializer.Serialize(file) + ":" + entry + "}}");
            int detectCalls = 0;
            var queue = FolderQueue.Scan(_dir, path => { detectCalls++; return new Detection { FilePath = path, TypeName = "Test" }; }, CancellationToken.None, useCache: true);
            Assert.Equal(1, detectCalls);
            Assert.NotEqual("stale", queue.Items[0].FileKey);
            // The new cache carries the version and is used again.
            Assert.Contains("\"Version\":" + FolderScanCache.CurrentVersion, File.ReadAllText(cachePath));
            detectCalls = 0;
            FolderQueue.Scan(_dir, path => { detectCalls++; return new Detection { FilePath = path, TypeName = "Test" }; }, CancellationToken.None, useCache: true);
            Assert.Equal(0, detectCalls);
        }
        finally { try { File.Delete(cachePath); } catch (IOException) { } }
    }

    [Fact]
    public void SliceStartDoesNotOverflowForHugeKeyspaces()
    {
        long keyspace = 630_000_000_000_000_000;   // 15 * keyspace overflows a long
        Assert.True(keyspace * 15 < 0 || (decimal)keyspace * 15 > long.MaxValue);
        Assert.Equal(472_500_000_000_000_000, CandidatePreview.SliceStart(keyspace, 15, 20));
        Assert.Equal(0, CandidatePreview.SliceStart(keyspace, 0, 20));
        Assert.Equal(long.MaxValue - 1, CandidatePreview.SliceStart(long.MaxValue, 20, 20));
        Assert.Equal(0, CandidatePreview.SliceStart(0, 3, 20));
    }

    [Fact]
    public async Task SampledDictionaryReachesTheEndOfTheWordlistWithoutRepeats()
    {
        string dictPath = Path.Combine(_dir, "big.txt");
        await File.WriteAllLinesAsync(dictPath, Enumerable.Range(0, 100_000).Select(i => $"word_{i:D6}"));
        var target = Target("ZIPC", 17200, "$pkzip2$1*1*2*0*1*1*0*0*0*0*0*0*0*0*$/pkzip2$");
        var spec = new AttackSpec { Kind = AttackKind.Dictionary, Rules = RulesPreset.AsIs };
        spec.Dictionaries[0] = dictPath;
        var sampled = await CandidatePreview.SampledAsync(spec, target, new PlannerContext { DataPath = _dir }, tool: null, count: 1000);
        Assert.Equal(1000, sampled.Count);
        Assert.Equal(sampled.Count, sampled.Distinct().Count());
        Assert.Contains(sampled, w => int.Parse(w["word_".Length..]) >= 95_000);
    }

    [Fact]
    public async Task SampledSmallDictionaryListsEachWordOnce()
    {
        string dictPath = Path.Combine(_dir, "small.txt");
        string[] words = Enumerable.Range(0, 30).Select(i => $"w{i:D2}").ToArray();
        await File.WriteAllLinesAsync(dictPath, words);
        var target = Target("ZIPC", 17200, "$pkzip2$1*1*2*0*1*1*0*0*0*0*0*0*0*0*$/pkzip2$");
        var spec = new AttackSpec { Kind = AttackKind.Dictionary, Rules = RulesPreset.AsIs };
        spec.Dictionaries[0] = dictPath;
        var sampled = await CandidatePreview.SampledAsync(spec, target, new PlannerContext { DataPath = _dir }, tool: null, count: 1000);
        Assert.Equal(words, sampled);

        // A slice never starts before the end of the previous one, also for the helper itself.
        var lines = CandidatePreview.SampleLinesFromFile(dictPath, 20, 3, CancellationToken.None);
        Assert.Equal(lines.Count, lines.Distinct().Count());
        Assert.Equal(words, lines);
    }

    [Fact]
    public void LocalMaskSamplingLeavesFilesAndLongMasksToHashcat()
    {
        string maskFile = Path.Combine(_dir, "masks.hcmask");
        File.WriteAllText(maskFile, "?d?d?d?d?d?d\n");
        string charsetFile = Path.Combine(_dir, "charset.hcchr");
        File.WriteAllText(charsetFile, "abc");

        static PreparedAttack Attack(params string[] args)
        {
            var p = new PreparedAttack { Description = "test" };
            p.Args.AddRange(args);
            return p;
        }
        IReadOnlyList<string>? Sample(params string[] args) => CandidatePreview.TrySampleMaskLocally(Attack(args), null, _dir, 50, CancellationToken.None);

        // Control: a plain mask is sampled locally (hashcat's mask order is known for the platform's runtime).
        var control = Sample("-a", "3", "?d?d?d?d?d?d");
        if (control is null) return;   // no known mask order on this platform: nothing more to compare
        Assert.Equal(50, control.Count);
        // A mask file and a charset file hold their own options; they are not literal text.
        Assert.Null(Sample("-a", "3", maskFile));
        Assert.Null(Sample("-a", "3", "-1", charsetFile, "?1?1?1?1?1?1"));
        // Longer than the 256 characters --stdout allows.
        Assert.Null(Sample("-a", "3", string.Concat(Enumerable.Repeat("?d", 257))));
        // An increment range beyond the limit is cut at the limit, like ExportCandidates does.
        var cut = Sample("-a", "3", "-i", "--increment-min", "255", "--increment-max", "260", string.Concat(Enumerable.Repeat("?d", 260)));
        Assert.NotNull(cut);
        Assert.All(cut!, c => Assert.InRange(c.Length, 255, 256));
    }

    [HashcatFact]
    public async Task CandidatePreviewSamplesAcrossFullMaskKeyspaceWithHashcat()
    {
        var tool = RecoverKit.Core.Hashcat.HashcatTool.Locate(null);
        Assert.NotNull(tool);

        var target = new HashTarget
        {
            FormatId = "ZIPC",
            FormatName = "ZIP",
            Protection = "ZipCrypto",
            Modes = [17200],
            HashLines = "$pkzip2$1*1*2*0*1*1*0*0*0*0*0*0*0*0*$/pkzip2$",
        };
        var ctx = new PlannerContext { DataPath = _dir, HashcatDir = tool.Directory, Hashcat = tool };

        // Fixed length mask > 250k candidates (uses TrySampleMaskWithHashcatAsync)
        var maskSpec = new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "?d?d?d?d?d?d", MinLength = 6, MaxLength = 6 };
        var sampled = await CandidatePreview.SampledAsync(maskSpec, target, ctx, tool, count: 200);
        Assert.True(sampled.Count >= 100, $"Expected >= 100 sampled candidates, got {sampled.Count}");
        Assert.True(sampled.Distinct().Count() >= 100);

        // Increment mask > 250k candidates (spans lengths 1..6)
        var incSpec = new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "?d?d?d?d?d?d", Increment = true, MinLength = 1, MaxLength = 6 };
        var sampledInc = await CandidatePreview.SampledAsync(incSpec, target, ctx, tool, count: 200);
        Assert.True(sampledInc.Count >= 100, $"Expected >= 100 increment sampled candidates, got {sampledInc.Count}");
        Assert.Contains(sampledInc, c => c.Length <= 2);
        Assert.Contains(sampledInc, c => c.Length == 6);
    }

    [HashcatFact(NeedsDevices = true)]
    public async Task MediumWinZipAesCracksEndToEndWithHashcat()
    {
        var tool = RecoverKit.Core.Hashcat.HashcatTool.Locate(null);
        Assert.NotNull(tool);

        byte[] password = Encoding.UTF8.GetBytes("hashcat");
        byte[] salt = new byte[16];
        RandomNumberGenerator.Fill(salt);
        byte[] derived = Rfc2898DeriveBytes.Pbkdf2(password, salt, 1000, HashAlgorithmName.SHA1, 32 * 2 + 2);
        byte[] pv = derived[64..66];
        byte[] hmacKey = derived[32..64];
        byte[] plain = new byte[5000];
        RandomNumberGenerator.Fill(plain);
        byte[] auth = HMACSHA1.HashData(hmacKey, plain)[..10];

        string zipPath = Path.Combine(_dir, "medium-crack.zip");
        File.WriteAllBytes(zipPath, BuildSingleWinZipAesZip("medium.bin", 3, [.. salt, .. pv, .. plain, .. auth]));
        var det = FormatDetector.Detect(zipPath);
        Assert.NotNull(det.Target);

        string dictPath = Path.Combine(_dir, "dict.txt");
        await File.WriteAllLinesAsync(dictPath, ["wrong1", "hashcat", "wrong2"]);

        var devices = await tool.DevicesAsync();
        Assert.NotEmpty(devices);

        var settings = new RecoverKit.Core.Settings
        {
            DataPath = _dir,
            SessionsDir = Path.Combine(_dir, "sessions"),
            DontUsePasswordCache = true,
            UseNativeCpuEngine = false,
            HybridCpuGpu = false,
            Strategy = devices.Any(d => d.IsGpu) ? RecoverKit.Core.DeviceStrategy.GpuOnly : RecoverKit.Core.DeviceStrategy.CpuOnly,
        };
        Directory.CreateDirectory(settings.SessionsDir);

        var session = new RecoverKit.Core.RecoverySession(tool, settings) { Devices = devices };
        var spec = new AttackSpec { Kind = AttackKind.Dictionary, Rules = RulesPreset.AsIs };
        spec.Dictionaries[0] = dictPath;

        var res = await session.RunAsync(det.Target!, zipPath, [spec], resume: null, CancellationToken.None);
        Assert.Equal(RecoverKit.Core.SessionOutcome.Found, res.Outcome);
        Assert.Equal(["hashcat"], res.Passwords);
    }

    [HashcatFact(NeedsDevices = true)]
    public async Task FolderBatcherRar3BatchRunsCleanlyInHashcatWithoutSameSaltError()
    {
        var tool = RecoverKit.Core.Hashcat.HashcatTool.Locate(null);
        Assert.NotNull(tool);

        // Example RAR3-p (23800) hash with password "hashcat" plus a duplicate copy and a same-salt conflict
        const string rar1 = "$RAR3$*1*ad56eb40219c9da2*834064ce*32*13*1*eb47b1abe17a1a75bce6c92ab1cef3f4126035ea95deaf08b3f32a0c7b8078e1*33";
        const string rarSameSalt = "$RAR3$*1*ad56eb40219c9da2*11111111*32*13*1*eb47b1abe17a1a75bce6c92ab1cef3f4126035ea95deaf08b3f32a0c7b8078e1*33";

        HashTarget MakeRar(string line) => new()
        {
            FormatId = "RAR3",
            FormatName = "RAR 3.x archive",
            Protection = "AES-128",
            Modes = [23800],
            HashLines = line,
            MaxPasswordLength = 128,
            Utf16Password = true,
        };

        var t1 = MakeRar(rar1);
        var tDup = MakeRar(rar1);
        var tConflict = MakeRar(rarSameSalt);

        var batcher = new FolderBatcher(t1);
        Assert.True(batcher.TryAdd(tDup));
        Assert.False(batcher.TryAdd(tConflict));

        var batchTarget = batcher.BuildTarget(2);
        string dictPath = Path.Combine(_dir, "rar-dict.txt");
        await File.WriteAllLinesAsync(dictPath, ["notthis", "hashcat"]);

        var devices = await tool.DevicesAsync();
        Assert.NotEmpty(devices);

        var settings = new RecoverKit.Core.Settings
        {
            DataPath = _dir,
            SessionsDir = Path.Combine(_dir, "sessions-rar"),
            DontUsePasswordCache = true,
            UseNativeCpuEngine = false,
            HybridCpuGpu = false,
            Strategy = devices.Any(d => d.IsGpu) ? RecoverKit.Core.DeviceStrategy.GpuOnly : RecoverKit.Core.DeviceStrategy.CpuOnly,
        };
        Directory.CreateDirectory(settings.SessionsDir);

        var session = new RecoverKit.Core.RecoverySession(tool, settings) { Devices = devices };
        var spec = new AttackSpec { Kind = AttackKind.Dictionary, Rules = RulesPreset.AsIs };
        spec.Dictionaries[0] = dictPath;

        var res = await session.RunAsync(batchTarget, Path.Combine(_dir, "a.rar"), [spec], resume: null, CancellationToken.None);
        Assert.Equal(RecoverKit.Core.SessionOutcome.Found, res.Outcome);
        Assert.Equal(["hashcat"], res.Passwords);
    }

    [HashcatFact(NeedsDevices = true)]
    public async Task FolderBatchOfTwoDistinctSaltWinZipFilesRunsInHashcatAndSameSaltIsRefused()
    {
        var tool = RecoverKit.Core.Hashcat.HashcatTool.Locate(null);
        Assert.NotNull(tool);
        var devices = await tool.DevicesAsync();
        Assert.NotEmpty(devices);

        HashTarget Make(string name, string password, byte[] salt)
        {
            string zip = Path.Combine(_dir, name);
            File.WriteAllBytes(zip, BuildSingleWinZipAesZip("e.bin", 3, AesEntry(password, salt, 3000)));
            return FormatDetector.Detect(zip).Target!;
        }
        byte[] saltA = new byte[16], saltB = new byte[16];
        RandomNumberGenerator.Fill(saltA);
        RandomNumberGenerator.Fill(saltB);
        var a = Make("batch-a.zip", "hashcat", saltA);
        var b = Make("batch-b.zip", "secondpw", saltB);
        var sameSalt = Make("batch-c.zip", "thirdpw", saltA);

        var batcher = new FolderBatcher(a);
        Assert.True(batcher.TryAdd(b));
        Assert.False(batcher.TryAdd(sameSalt));   // hashcat -m 13600 would refuse the pair with its same-salt error
        var batchTarget = batcher.BuildTarget(2);
        Assert.Equal(2, batchTarget.HashLines.Split('\n').Length);

        string dictPath = Path.Combine(_dir, "batch-dict.txt");
        await File.WriteAllLinesAsync(dictPath, ["nope", "hashcat", "secondpw"]);
        var settings = new RecoverKit.Core.Settings
        {
            DataPath = _dir,
            SessionsDir = Path.Combine(_dir, "sessions-batch"),
            DontUsePasswordCache = true,
            UseNativeCpuEngine = false,
            HybridCpuGpu = false,
            Strategy = devices.Any(d => d.IsGpu) ? RecoverKit.Core.DeviceStrategy.GpuOnly : RecoverKit.Core.DeviceStrategy.CpuOnly,
        };
        Directory.CreateDirectory(settings.SessionsDir);
        var spec = new AttackSpec { Kind = AttackKind.Dictionary, Rules = RulesPreset.AsIs };
        spec.Dictionaries[0] = dictPath;
        var res = await new RecoverKit.Core.RecoverySession(tool, settings) { Devices = devices }
            .RunAsync(batchTarget, Path.Combine(_dir, "batch-a.zip"), [spec], resume: null, CancellationToken.None);
        Assert.Equal(RecoverKit.Core.SessionOutcome.Found, res.Outcome);
        Assert.Equal(["hashcat", "secondpw"], res.Passwords.Order(StringComparer.Ordinal).ToArray());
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
