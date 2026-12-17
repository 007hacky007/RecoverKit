using RecoverKit.Core.Attacks;
using RecoverKit.Core.Formats;
using RecoverKit.Core.Native.Kernels;

namespace RecoverKit.Core.Folder;

/// <summary>
/// Groups compatible single-hash folder targets into a multi-hash batch while preventing
/// duplicate-salt conflicts that cause hashcat plugins to reject the batch.
/// </summary>
public sealed class FolderBatcher
{
    private readonly HashTarget _first;
    private readonly int _mode;
    private readonly HashSet<string> _seenHashes = new(StringComparer.Ordinal);
    private readonly HashSet<string> _seenSalts = new(StringComparer.Ordinal);
    private readonly List<string> _uniqueHashes = [];

    public FolderBatcher(HashTarget first)
    {
        _first = first;
        _mode = first.Modes[0];
        TryAdd(first);
    }

    public static bool CanBatch(HashTarget t) =>
        t.Modes.Count == 1
        && t.SevenZipCpu is null
        && t.Rar3File is null
        && t.ZipPartial is null
        && t.ZipCheckBytes is null
        && t.StayZip is null
        && t.VolumeCredentials is null
        && t.ConfirmPassword is null
        && !TrueCryptSha512Kernel.SupportsMode(t.Modes[0])
        && t.FullHashLines is null
        // Key search reads only the first hash line and keeps one key per document, so it cannot attack several files at once.
        && !KeySearch.Supports(t)
        && !string.IsNullOrWhiteSpace(t.HashLines)
        && !t.HashLines.Trim().Contains('\n');

    public static bool CanPair(HashTarget first, HashTarget candidate) =>
        CanBatch(first)
        && CanBatch(candidate)
        && candidate.FormatId == first.FormatId
        && candidate.Modes[0] == first.Modes[0]
        && candidate.MaxPasswordLength == first.MaxPasswordLength
        && candidate.Utf16Password == first.Utf16Password;

    /// <summary>
    /// Adds <paramref name="candidate"/> if it is compatible with the batch and does not introduce
    /// a distinct hash sharing a salt already in the batch (hashcat plugins such as RAR3-p, RAR5 and
    /// WinZip AES reject multiple distinct hashes with the same salt).
    /// </summary>
    public bool TryAdd(HashTarget candidate)
    {
        if (!CanAdd(candidate)) return false;
        string line = candidate.HashLines.Trim();
        if (_seenHashes.Contains(line)) return true;

        string? salt = SaltKey(_mode, line);
        _seenHashes.Add(line);
        if (salt is not null) _seenSalts.Add(salt);
        _uniqueHashes.Add(line);
        return true;
    }

    /// <summary>Whether <see cref="TryAdd"/> would accept <paramref name="candidate"/>; changes nothing.</summary>
    public bool CanAdd(HashTarget candidate)
    {
        if (!CanPair(_first, candidate)) return false;
        string line = candidate.HashLines.Trim();
        if (_seenHashes.Contains(line)) return true;
        string? salt = SaltKey(_mode, line);
        return salt is null || !_seenSalts.Contains(salt);
    }

    public HashTarget BuildTarget(int fileCount) => new()
    {
        FormatId = _first.FormatId,
        FormatName = $"{_first.FormatName} ({fileCount} files)",
        Protection = _first.Protection,
        Modes = _first.Modes,
        HashLines = string.Join('\n', _uniqueHashes),
        Speed = _first.Speed,
        MaxPasswordLength = _first.MaxPasswordLength,
        Utf16Password = _first.Utf16Password,
    };

    /// <summary>
    /// Extracts the salt identifier of a hash line, or null when the mode has no known salt conflict or is unknown.
    /// Testing with hashcat 8.1 showed that among the modes RecoverKit's extractors produce only 13000 (RAR5), 13600
    /// (WinZip AES), 23700 and 23800 (RAR3-p) refuse a batch of distinct hashes with one salt. The keys of the other modes
    /// are a conservative extra (a file that shares a salt there is attacked on its own); 7-Zip (11600) has no key because
    /// 7-Zip leaves its salt field empty, so every 7z would look like a conflict.
    /// </summary>
    internal static string? SaltKey(int mode, string hashLine)
    {
        string line = hashLine.Trim();
        if (line.Length == 0) return null;
        string[] f;
        switch (mode)
        {
            case 12500:
                // $RAR3$*0*<salt>*<data>
                f = line.Split('*');
                return f.Length >= 4 && f[0] == "$RAR3$" && f[1] == "0" ? f[2] : null;
            case 23700 or 23800:
                // $RAR3$*1*<salt>*<crc>*...
                f = line.Split('*');
                return f.Length >= 9 && f[0] == "$RAR3$" && f[1] == "1" ? f[2] : null;
            case 13000:
                // $rar5$16$<salt>$<kdf>$<iv>$8$<check>
                f = line.Split('$');
                return f.Length >= 7 && f[1] == "rar5" ? f[3] : null;
            case 13600:
                // $zip2$*0*<strength>*0*<salt>*<pv>*...
                f = line.Split('*');
                return f.Length >= 10 && f[0] == "$zip2$" ? f[4] : null;
            case 10400 or 10500 or 10510 or 10600 or 10700:
                // $pdf$v*r*len*p*encMeta*idLen*id*...
                f = line.Split('*');
                return f.Length >= 8 && f[0].StartsWith("$pdf$", StringComparison.Ordinal) ? f[6] : null;
            case 18400 or 18600:
                // $odf$*cipher*hash*iter*keySize*checksum*ivLen*iv*saltLen*salt*...
                f = line.Split('*');
                return f.Length >= 10 && f[0] == "$odf$" ? f[9] : null;
            case 18900:
                // $ab$<ver>*0*<rounds>*<userSalt>*<checksumSalt>*<iv>*<blob>
                f = line.Split('*');
                return f.Length >= 7 && f[0].StartsWith("$ab$", StringComparison.Ordinal) ? f[3] + "*" + f[4] : null;
            case 14700 or 14800:
                // $itunes_backup$*<ver>*<wpky>*<iter>*<salt>*<dpic>*<dpsl>
                f = line.Split('*');
                return f.Length >= 7 && f[0] == "$itunes_backup$" ? f[4] + "*" + f[6] : null;
            case 9400 or 9500 or 9600:
                // $office$*ver*spin*bits*saltLen*salt*...
                f = line.Split('*');
                return f.Length >= 8 && f[0] == "$office$" ? f[5] : null;
            case 9700 or 9800:
                // $oldoffice$type*salt*...
                f = line.Split('*');
                return f.Length >= 4 && f[0].StartsWith("$oldoffice$", StringComparison.Ordinal) ? f[1] : null;
            case 13400:
                // $keepass$*ver*rounds*flag*salt*...
                f = line.Split('*');
                return f.Length >= 6 && f[0] == "$keepass$" ? f[4] : null;
            default:
                return null;
        }
    }

    /// <summary>
    /// Sets <see cref="FolderQueue.Position"/> to the first pending item at or after <paramref name="fromIndex"/> (the item
    /// the run is at), or past the end when none is left. Never moves the position back before <paramref name="fromIndex"/>.
    /// </summary>
    public static void AdvancePositionToNextPending(FolderQueue queue, int fromIndex)
    {
        int next = -1;
        for (int i = Math.Max(0, fromIndex); i < queue.Items.Count; i++)
            if (queue.Items[i].State == FolderItemState.Pending) { next = i; break; }
        queue.Position = next >= 0 ? next : queue.Items.Count;
    }
}
