using System.Text.Json;
using System.Text.Json.Serialization;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.Formats;
using RecoverKit.Core.Hashcat;

namespace RecoverKit.Core.Folder;

public enum FolderItemState { Pending, Found, NotFound, Unlocked, Error, NotProtected, Unreadable }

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
}

/// <summary>The files of a folder run, the attack choice and how far the run got. Saved as JSON so a stopped run can continue.</summary>
public sealed class FolderQueue
{
    public string Folder { get; set; } = "";
    /// <summary><see cref="FolderPlan.Automatic"/>, a scenario name, or <see cref="FolderPlan.Custom"/>.</summary>
    public string Choice { get; set; } = FolderPlan.Automatic;
    public List<AttackSpec>? CustomSteps { get; set; }
    public List<FolderItem> Items { get; set; } = new();
    public int Position { get; set; }

    public static string DefaultPath => System.IO.Path.Combine(Settings.AppDataDir, "folder-queue.json");

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };

    /// <summary>
    /// Every file under <paramref name="folder"/> (subfolders included), in path order, classified by
    /// <paramref name="detect"/>: Pending when it has a target, NotProtected when not, Unreadable when it cannot be read.
    /// </summary>
    public static FolderQueue Scan(string folder, Func<string, Detection> detect, CancellationToken ct)
    {
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        var files = Directory.EnumerateFiles(folder, "*", options).Order(StringComparer.OrdinalIgnoreCase).ToList();
        var queue = new FolderQueue { Folder = folder };
        foreach (var file in files)
        {
            ct.ThrowIfCancellationRequested();
            var item = new FolderItem { Path = file };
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
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                item.State = FolderItemState.Unreadable;
                item.Message = ex.Message;
            }
            queue.Items.Add(item);
        }
        return queue;
    }

    /// <summary>Start of <see cref="Detection.Message"/> when FormatDetector could not open the file.</summary>
    internal const string CannotOpenPrefix = "Cannot open file: ";

    /// <summary>The first pending file at or after <see cref="Position"/>, or null when none is left.</summary>
    public FolderItem? Next()
    {
        for (int i = Math.Max(0, Position); i < Items.Count; i++)
            if (Items[i].State == FolderItemState.Pending) return Items[i];
        return null;
    }

    /// <summary>
    /// Records the outcome of a file. Stopped and environment errors (which would hit every file) leave
    /// it pending, and the run stays at it; any other outcome finishes it and moves past it.
    /// </summary>
    public void Complete(FolderItem item, SessionResult r)
    {
        int index = Items.IndexOf(item);
        bool pending = r.Outcome == SessionOutcome.Stopped || r.Outcome == SessionOutcome.Error && IsEnvironmentError(r.Error);
        switch (r.Outcome)
        {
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
    /// True for errors that would hit every file (no usable device or platform, hashcat blocked or not
    /// starting): the run pauses at the file and keeps it pending instead of marking it failed.
    /// </summary>
    public static bool IsEnvironmentError(string? error)
    {
        if (string.IsNullOrEmpty(error)) return false;
        return error.StartsWith(HashcatRunner.NoCpuDeviceMessage, StringComparison.Ordinal)
            || error.Contains("No OpenCL, HIP or CUDA compatible platform", StringComparison.OrdinalIgnoreCase)
            || error == SmartAppControl.BlockedMessage
            // HashcatTool.StartTimeoutMessage: "hashcat did not start within N s. ..."
            || error.Contains("did not start", StringComparison.Ordinal)
            // SmartAppControl.Explain, another application control policy blocking hashcat.
            || error.Contains(SmartAppControl.PolicyBlockedFragment, StringComparison.Ordinal)
            // HashcatTool.DevicesTimeoutMessage: hashcat -I hung on a driver or OpenCL runtime.
            || error.Contains(HashcatTool.DevicesTimeoutFragment, StringComparison.Ordinal);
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
        try { return File.Exists(path) ? JsonSerializer.Deserialize<FolderQueue>(File.ReadAllText(path), Json) : null; }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or NotSupportedException) { return null; }
    }

    /// <summary>Skipped counts files that were not attacked (not protected or unreadable); Left counts pending files.</summary>
    public (int Found, int NotFound, int Unlocked, int Errors, int Skipped, int Left) Counts()
    {
        int Count(params FolderItemState[] states) => Items.Count(i => states.Contains(i.State));
        return (Count(FolderItemState.Found), Count(FolderItemState.NotFound), Count(FolderItemState.Unlocked),
            Count(FolderItemState.Error), Count(FolderItemState.NotProtected, FolderItemState.Unreadable), Count(FolderItemState.Pending));
    }
}
