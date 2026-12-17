using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.Formats;
using RecoverKit.Core.Hashcat;

namespace RecoverKit.Core.Folder;

/// <summary>
/// AlreadyTried: every chosen attack already ran to the end on the file without a find, so it was not attacked again.
/// Skipped: the user skipped the file or its time limit ran out; its saved session state is kept, so it can be resumed on its own.
/// </summary>
public enum FolderItemState { Pending, Found, NotFound, Unlocked, Error, NotProtected, Unreadable, AlreadyTried, Skipped }

/// <summary>Whether a folder run pauses at the file just attacked, and why.</summary>
public enum FolderPause { None, Environment, RepeatedError }

/// <summary>One file of a folder run.</summary>
public sealed class FolderItem
{
    public string Path { get; set; } = "";
    /// <summary><see cref="SessionState.KeyFor"/> of the file's target (the history's file key), when it has one.</summary>
    public string? FileKey { get; set; }
    /// <summary>Format name of the target, or the detected file type when there is no target.</summary>
    public string? Format { get; set; }
    public FolderItemState State { get; set; }
    /// <summary>Why the file is skipped or failed; for Unlocked, the decrypted copy. Never a password.</summary>
    public string? Message { get; set; }
    /// <summary>Wall-clock time the file was attacked over all runs of the folder (paused time included).</summary>
    public TimeSpan Elapsed { get; set; }
}

/// <summary>The files of a folder run, the attack choice and how far the run got. Saved as JSON so a stopped run can continue.</summary>
public sealed partial class FolderQueue
{
    public string Folder { get; set; } = "";
    /// <summary><see cref="FolderPlan.Automatic"/>, a scenario name, or <see cref="FolderPlan.Custom"/>.</summary>
    public string Choice { get; set; } = FolderPlan.Automatic;
    public List<AttackSpec>? CustomSteps { get; set; }
    public List<FolderItem> Items { get; set; } = new();
    public int Position { get; set; }
    /// <summary>
    /// The error that paused the run because two files in a row ended with it. When the run is continued, a file that
    /// ends with this error again fails on its own instead of pausing the run once more.
    /// </summary>
    public string? PausedError { get; set; }
    /// <summary>Run attacks that already ran to the end on a file without a find again, instead of skipping them.</summary>
    public bool RepeatFailed { get; set; }
    /// <summary>Wall-clock time after which a file is given up and skipped; null means no limit.</summary>
    public TimeSpan? TimeLimit { get; set; }

    public static string DefaultPath => System.IO.Path.Combine(Settings.AppDataDir, "folder-queue.json");

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };

    /// <summary>
    /// Every file under <paramref name="folder"/> (subfolders included), in path order, classified by
    /// <paramref name="detect"/>: Pending when it has a target, NotProtected when not, Unreadable when it cannot be read.
    /// <paramref name="progress"/> gets (files checked, files found) before each file and at the end.
    /// </summary>
    public static FolderQueue Scan(string folder, Func<string, Detection> detect, CancellationToken ct,
        IProgress<(int Done, int Total)>? progress = null, bool useCache = true)
    {
        var files = Files(folder, ct);
        files.Sort(StringComparer.OrdinalIgnoreCase);
        files = DeduplicateMultiVolumeParts(files);
        var cache = useCache ? FolderScanCache.Load(folder) : null;
        var nextCache = useCache ? new FolderScanCache() : null;
        var queue = new FolderQueue { Folder = folder };
        foreach (var file in files)
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report((queue.Items.Count, files.Count));
            var item = new FolderItem { Path = file };
            FileInfo? fi = null;
            try { fi = new FileInfo(file); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { }

            if (cache is not null && fi is { Exists: true }
                && cache.Entries.TryGetValue(file, out var cached)
                && cached.Size == fi.Length && cached.ModifiedUtc == fi.LastWriteTimeUtc)
            {
                item.State = cached.State;
                item.Format = cached.Format;
                item.FileKey = cached.FileKey;
                item.Message = cached.Message;
                nextCache!.Entries[file] = cached;
                queue.Items.Add(item);
                continue;
            }

            try
            {
                var d = detect(file);
                if (d.Target is { } target)
                {
                    item.State = FolderItemState.Pending;
                    item.Format = target.FormatName;
                    item.FileKey = SessionState.KeyFor(target);
                }
                else
                {
                    // FormatDetector.Detect reports its own read failures as a message instead of throwing.
                    item.State = d.Message?.StartsWith(CannotOpenPrefix, StringComparison.Ordinal) == true
                        ? FolderItemState.Unreadable : FolderItemState.NotProtected;
                    item.Format = d.TypeName;
                    item.Message = d.Message;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // A damaged file can make a parser throw anything (InvalidDataException, IndexOutOfRangeException, ...);
                // it must not stop the scan of the other files.
                if (ex is not (IOException or UnauthorizedAccessException))
                    DebugLog.Warn($"Folder scan: detection failed with {ex.GetType().Name}");
                item.State = FolderItemState.Unreadable;
                item.Message = ex.Message;
            }
            if (nextCache is not null && fi is { Exists: true })
            {
                nextCache.Entries[file] = new FolderScanCache.Entry
                {
                    Size = fi.Length,
                    ModifiedUtc = fi.LastWriteTimeUtc,
                    State = item.State,
                    Format = item.Format,
                    FileKey = item.FileKey,
                    Message = item.Message,
                };
            }
            queue.Items.Add(item);
        }
        nextCache?.Save(folder);
        progress?.Report((files.Count, files.Count));
        return queue;
    }

    /// <summary>
    /// Omits secondary parts of split/multi-volume archives (.7z.002, .zip.002, .z01, .part2.rar, .r00, etc.)
    /// when the primary volume is present in the same folder so the archive is only queued once.
    /// </summary>
    internal static List<string> DeduplicateMultiVolumeParts(List<string> files)
    {
        var present = new HashSet<string>(files, StringComparer.OrdinalIgnoreCase);
        var result = new List<string>(files.Count);
        foreach (var file in files)
        {
            if (IsSecondaryVolumePart(file, present)) continue;
            result.Add(file);
        }
        return result;
    }

    private static bool IsSecondaryVolumePart(string path, HashSet<string> present)
    {
        var mRarPart = RarPartRegex().Match(path);
        if (mRarPart.Success && int.TryParse(mRarPart.Groups[2].Value, out int rarNum) && rarNum > 1)
        {
            string stem = mRarPart.Groups[1].Value;
            int width = mRarPart.Groups[2].Value.Length;
            for (int i = 1; i < rarNum; i++)
            {
                if (present.Contains($"{stem}.part{i.ToString().PadLeft(width, '0')}.rar")
                    || present.Contains($"{stem}.part{i}.rar"))
                    return true;
            }
        }

        var mRarOld = RarOldPartRegex().Match(path);
        if (mRarOld.Success && present.Contains(mRarOld.Groups[1].Value + ".rar"))
            return true;

        var mZipSpan = ZipSpannedPartRegex().Match(path);
        if (mZipSpan.Success && present.Contains(mZipSpan.Groups[1].Value + ".zip"))
            return true;

        var mNum = NumberedVolumeRegex().Match(path);
        if (mNum.Success && int.TryParse(mNum.Groups[2].Value, out int partNum) && partNum > 1)
        {
            string stem = mNum.Groups[1].Value;
            int width = mNum.Groups[2].Value.Length;
            for (int i = 1; i < partNum; i++)
            {
                if (present.Contains(stem + i.ToString().PadLeft(width, '0')))
                    return true;
            }
        }

        return false;
    }

    [GeneratedRegex(@"^(.*)\.part0*(\d+)\.rar$", RegexOptions.IgnoreCase)]
    private static partial Regex RarPartRegex();

    [GeneratedRegex(@"^(.*)\.r\d{2,}$", RegexOptions.IgnoreCase)]
    private static partial Regex RarOldPartRegex();

    [GeneratedRegex(@"^(.*)\.z\d{2,}$", RegexOptions.IgnoreCase)]
    private static partial Regex ZipSpannedPartRegex();

    [GeneratedRegex(@"^(.*\.)(\d{3,})$", RegexOptions.IgnoreCase)]
    private static partial Regex NumberedVolumeRegex();

    /// <summary>
    /// Every file under <paramref name="folder"/>, hidden ones and links included. Subfolders that are
    /// reparse points (symbolic links, junctions) are not entered, so a link to a parent cannot loop;
    /// files with the reparse attribute (symbolic links, OneDrive placeholders) are kept.
    /// </summary>
    private static List<string> Files(string folder, CancellationToken ct)
    {
        var options = new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = 0 };
        var files = new List<string>();
        var pending = new Stack<string>();
        pending.Push(folder);
        while (pending.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var dir = new DirectoryInfo(pending.Pop());
            try
            {
                foreach (var file in dir.EnumerateFiles("*", options))
                {
                    ct.ThrowIfCancellationRequested();
                    files.Add(file.FullName);
                }
                foreach (var sub in dir.EnumerateDirectories("*", options))
                    if (!sub.Attributes.HasFlag(FileAttributes.ReparsePoint)) pending.Push(sub.FullName);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                if (dir.FullName == new DirectoryInfo(folder).FullName) throw;
                DebugLog.Warn($"Folder scan: a subfolder could not be listed ({ex.GetType().Name})");
            }
        }
        return files;
    }

    /// <summary>Start of <see cref="Detection.Message"/> when FormatDetector could not open the file.</summary>
    internal const string CannotOpenPrefix = "Cannot open file: ";

    /// <summary>
    /// Sets files that ended without a password (NotFound, AlreadyTried) back to Pending when the file's target is no longer the
    /// one they were attacked as (<see cref="FolderItem.FileKey"/> differs from <see cref="SessionState.KeyFor"/> of the target
    /// <paramref name="detect"/> gives now): the file was replaced, or RecoverKit now checks it differently (1.12.0 gave hashcat
    /// only a placeholder for WinZip AES entries over 4 KiB, which could never match). A file that cannot be read or has no
    /// target any more keeps its state. When any file is reset, the run moves back to the first pending file. Returns the reset
    /// files.
    /// </summary>
    public IReadOnlyList<FolderItem> ResetChangedTargets(Func<string, HashTarget?> detect, CancellationToken ct = default)
    {
        var reset = new List<FolderItem>();
        foreach (var item in Items)
        {
            ct.ThrowIfCancellationRequested();
            if (item.State is not (FolderItemState.NotFound or FolderItemState.AlreadyTried) || item.FileKey is null) continue;
            HashTarget? target;
            try { target = detect(item.Path); }
            catch (Exception ex) when (ex is not OutOfMemoryException) { continue; }
            if (target is null) continue;
            string key = SessionState.KeyFor(target);
            if (string.Equals(key, item.FileKey, StringComparison.Ordinal)) continue;
            item.State = FolderItemState.Pending;
            item.Message = null;
            item.FileKey = key;
            item.Format = target.FormatName;
            reset.Add(item);
        }
        if (reset.Count > 0) FolderBatcher.AdvancePositionToNextPending(this, 0);
        return reset;
    }

    /// <summary>The first pending file at or after <see cref="Position"/>, or null when none is left.</summary>
    public FolderItem? Next()
    {
        for (int i = Math.Max(0, Position); i < Items.Count; i++)
            if (Items[i].State == FolderItemState.Pending) return Items[i];
        return null;
    }

    /// <summary>
    /// Marks a pending file as skipped with <paramref name="reason"/> and moves the run past it. Does nothing on a file
    /// that is already finished, so a found password is never overwritten by a skip.
    /// </summary>
    public void Skip(FolderItem item, string reason)
    {
        if (item.State != FolderItemState.Pending) return;
        item.State = FolderItemState.Skipped;
        item.Message = reason;
        int index = Items.IndexOf(item);
        if (index >= 0 && Position <= index) Position = index + 1;
    }

    /// <summary>A time limit as "2 h 30 min", "45 min" or "3 h" (whole minutes).</summary>
    public static string LimitText(TimeSpan limit)
    {
        long minutes = Math.Max(0, (long)Math.Round(limit.TotalMinutes));
        long h = minutes / 60, m = minutes % 60;
        if (h == 0) return m + " min";
        return m == 0 ? h + " h" : h + " h " + m + " min";
    }

    /// <summary>
    /// Records the outcome of a file. A found password always finishes it as found, whatever the outcome. Otherwise
    /// stopped and environment errors (which would hit every file) leave it pending, and the run stays at it; any other
    /// outcome finishes it and moves past it.
    /// </summary>
    public void Complete(FolderItem item, SessionResult r)
    {
        int index = Items.IndexOf(item);
        bool found = r.Passwords.Count > 0;
        bool pending = !found && (r.Outcome == SessionOutcome.Stopped || r.Outcome == SessionOutcome.Error && IsEnvironmentError(r.Error));
        switch (r.Outcome)
        {
            case var _ when found:
            case SessionOutcome.Found or SessionOutcome.FoundInCache:
                item.State = FolderItemState.Found; item.Message = null; break;
            case SessionOutcome.KeyRecovered:
                item.State = FolderItemState.Unlocked; item.Message = r.DecryptedCopy; break;
            case SessionOutcome.NotFound:
                item.State = FolderItemState.NotFound; item.Message = null; break;
            case SessionOutcome.Error when !pending:
                item.State = FolderItemState.Error; item.Message = r.Error; break;
            default:
                item.State = FolderItemState.Pending; break;
        }
        if (index >= 0) Position = pending ? index : index + 1;
    }

    /// <summary>
    /// Records the result of an attacked file and says whether the run pauses at it. <paramref name="previousError"/> is
    /// the error of the file attacked just before in this run (null when it had none); <paramref name="startFailed"/> is
    /// true when hashcat could not be started at all. An environment error or the same error twice in a row (except
    /// <see cref="PausedError"/>, which the user chose to continue past) keeps the file pending and pauses the run.
    /// A found password is always recorded.
    /// </summary>
    public FolderPause Record(FolderItem item, SessionResult r, string? previousError, bool startFailed = false)
    {
        bool environment = startFailed || r.Outcome == SessionOutcome.Error && IsEnvironmentError(r.Error);
        if (r.Passwords.Count > 0)
        {
            Complete(item, r);
            return environment ? FolderPause.Environment : FolderPause.None;
        }
        int index = Items.IndexOf(item);
        if (environment)
        {
            if (index >= 0) Position = index;
            return FolderPause.Environment;
        }
        if (r.Outcome == SessionOutcome.Error && IsRepeatedError(previousError, r.Error) && !IsRepeatedError(PausedError, r.Error))
        {
            PausedError = r.Error;
            if (index >= 0) Position = index;
            return FolderPause.RepeatedError;
        }
        Complete(item, r);
        return FolderPause.None;
    }

    /// <summary>
    /// True for errors that would hit every file (no usable device or platform, hashcat blocked or not
    /// starting): the run pauses at the file and keeps it pending instead of marking it failed.
    /// </summary>
    public static bool IsEnvironmentError(string? error)
    {
        if (string.IsNullOrEmpty(error)) return false;
        return HashcatRunner.IsNoCpuDeviceError(error)
            || HashcatRunner.IsNoPlatformError(error)
            || error == SmartAppControl.BlockedMessage
            // HashcatTool.StartTimeoutMessage: "hashcat did not start within N s. ..."
            || error.StartsWith(HashcatTool.StartTimeoutPrefix, StringComparison.Ordinal)
            // SmartAppControl.Explain, another application control policy blocking hashcat.
            || error.Contains(SmartAppControl.PolicyBlockedFragment, StringComparison.Ordinal)
            // HashcatTool.DevicesTimeoutMessage: hashcat -I hung on a driver or OpenCL runtime.
            || error.Contains(HashcatTool.DevicesTimeoutFragment, StringComparison.Ordinal);
    }

    /// <summary>
    /// True when two files attacked one after the other both ended with the same error text: probably a problem of
    /// the setup, not of the files, so the run pauses instead of failing the remaining files.
    /// </summary>
    public static bool IsRepeatedError(string? previous, string? current)
    {
        if (string.IsNullOrWhiteSpace(previous) || string.IsNullOrWhiteSpace(current)) return false;
        return string.Equals(previous.Trim(), current.Trim(), StringComparison.Ordinal);
    }

    public void Save(string path)
    {
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path))!);
        string temp = path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(this, Json));
        File.Move(temp, path, overwrite: true);
    }

    /// <summary>The saved queue, or null when there is none or it cannot be read.</summary>
    public static FolderQueue? Load(string path)
    {
        try
        {
            if (!File.Exists(path)) return null;
            var q = JsonSerializer.Deserialize<FolderQueue>(File.ReadAllText(path), Json);
            return q?.Items is null || q.Items.Any(i => i is null) ? null : q;
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or NotSupportedException) { return null; }
    }

    /// <summary>
    /// NotFound includes already tried files; Skipped counts files that were not attacked (not protected or unreadable);
    /// Left counts pending files; UserSkipped counts files skipped by the user or by the time limit.
    /// </summary>
    public (int Found, int NotFound, int Unlocked, int Errors, int Skipped, int Left, int UserSkipped) Counts()
    {
        int Count(params FolderItemState[] states) => Items.Count(i => states.Contains(i.State));
        return (Count(FolderItemState.Found), Count(FolderItemState.NotFound, FolderItemState.AlreadyTried), Count(FolderItemState.Unlocked),
            Count(FolderItemState.Error), Count(FolderItemState.NotProtected, FolderItemState.Unreadable), Count(FolderItemState.Pending),
            Count(FolderItemState.Skipped));
    }
}
