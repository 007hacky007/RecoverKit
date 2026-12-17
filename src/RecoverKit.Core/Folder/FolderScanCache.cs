using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RecoverKit.Core.Folder;

/// <summary>
/// Persists per-file detection results for <see cref="FolderQueue.Scan"/> keyed by path, size, and
/// UTC modification time so reopening an unchanged folder avoids re-parsing every file.
/// </summary>
internal sealed class FolderScanCache
{
    internal sealed class Entry
    {
        public long Size { get; set; }
        public DateTime ModifiedUtc { get; set; }
        public FolderItemState State { get; set; }
        public string? Format { get; set; }
        public string? FileKey { get; set; }
        public string? Message { get; set; }
    }

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter() },
    };

    private static readonly StringComparer PathComparer =
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    /// <summary>
    /// Bump when what detection stores per file changes (the state, format name or file key of a target), so caches written by
    /// another version are discarded instead of keeping stale entries. 2: oversized WinZip AES targets got their own file key.
    /// </summary>
    internal const int CurrentVersion = 2;

    /// <summary>The <see cref="CurrentVersion"/> the cache was written with; 0 (absent) in caches of older versions.</summary>
    public int Version { get; set; }

    public Dictionary<string, Entry> Entries { get; set; } = new(PathComparer);

    public static string CachePathFor(string folder)
    {
        string norm = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));
        if (OperatingSystem.IsWindows()) norm = norm.ToUpperInvariant();
        string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(norm)))[..16].ToLowerInvariant();
        return Path.Combine(Settings.AppDataDir, "folder-cache", hash + ".json");
    }

    public static FolderScanCache Load(string folder)
    {
        try
        {
            string path = CachePathFor(folder);
            if (!File.Exists(path)) return new();
            var loaded = JsonSerializer.Deserialize<FolderScanCache>(File.ReadAllText(path), Json);
            if (loaded?.Entries is null || loaded.Version != CurrentVersion) return new();
            return new FolderScanCache
            {
                Version = CurrentVersion,
                Entries = new Dictionary<string, Entry>(loaded.Entries, PathComparer),
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or ArgumentException)
        {
            return new();
        }
    }

    public void Save(string folder)
    {
        try
        {
            string path = CachePathFor(folder);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            Version = CurrentVersion;
            File.WriteAllText(path, JsonSerializer.Serialize(this, Json));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // Best-effort cache; never fail a folder scan because of cache write issues.
        }
    }
}
