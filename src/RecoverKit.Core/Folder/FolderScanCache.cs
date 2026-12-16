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

    public Dictionary<string, Entry> Entries { get; set; } = new(StringComparer.OrdinalIgnoreCase);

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
            if (loaded?.Entries is null) return new();
            return new FolderScanCache
            {
                Entries = new Dictionary<string, Entry>(loaded.Entries, StringComparer.OrdinalIgnoreCase),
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
            File.WriteAllText(path, JsonSerializer.Serialize(this, Json));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // Best-effort cache; never fail a folder scan because of cache write issues.
        }
    }
}
