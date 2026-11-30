using System.Security.Cryptography;
using System.Text;
using RecoverKit.Core.Hashcat;

namespace RecoverKit.Core.Attacks;

/// <summary>Passwords recovered earlier (potfile and volume password cache), tried first as a dictionary step.</summary>
public static class KnownPasswords
{
    /// <summary>
    /// The plain of every line (text after the last ':', then after each earlier ':' as extra candidates), deduplicated
    /// by bytes, first-seen order.
    /// </summary>
    public static IReadOnlyList<byte[]> Read(IEnumerable<string> potfiles)
    {
        var result = new List<byte[]>();
        var seen = new HashSet<string>();
        foreach (var file in potfiles)
        {
            string[] lines;
            try
            {
                if (!File.Exists(file)) continue;
                lines = File.ReadAllLines(file, new UTF8Encoding(false));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
            foreach (var raw in lines)
            {
                string line = raw.TrimEnd('\r');
                // The text after the last ':' is the plain of a hashcat line; a plain written raw by older versions
                // of the CPU engine may itself contain ':', so the text after every earlier ':' is tried too.
                for (int colon = line.LastIndexOf(':'); colon >= 0; colon = colon == 0 ? -1 : line.LastIndexOf(':', colon - 1))
                {
                    string plain = line[(colon + 1)..];
                    if (plain.Length == 0) continue;
                    var bytes = PasswordConfirmation.PlainBytes(plain);
                    if (bytes.Length == 0) continue;
                    if (seen.Add(Convert.ToHexString(bytes))) result.Add(bytes);
                }
            }
        }
        return result;
    }

    /// <summary>Removes the plaintext lists; they must not outlive the password cache they came from.</summary>
    public static void Delete(Settings s) => Delete(Settings.AppDataDir);

    /// <summary>Removes every known-passwords list in <paramref name="dir"/>.</summary>
    public static void Delete(string dir)
    {
        try
        {
            foreach (var f in Directory.EnumerateFiles(dir, "known-passwords*.txt")) File.Delete(f);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { DebugLog.Warn("Cannot remove the known passwords list: " + ex.Message); }
    }

    public static AttackSpec? Step(Settings s)
    {
        var potfiles = new List<string> { s.PotfilePath };
        try { potfiles.AddRange(Directory.EnumerateFiles(s.VolumePasswordCacheDir, "*.potfile").Order(StringComparer.Ordinal)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return Step(s, Settings.AppDataDir, potfiles);
    }

    /// <summary>
    /// The list is written to <c>known-passwords-&lt;hash of content&gt;.txt</c> in <paramref name="outputDir"/>, so a session
    /// stopped in this step always resumes against the same file. Other content-named files are left in place.
    /// </summary>
    public static AttackSpec? Step(Settings s, string outputDir, IEnumerable<string> potfiles) => Step(s, outputDir, potfiles, null);

    /// <param name="afterWrite">Test hook, called with the temporary file after the list is written to it.</param>
    internal static AttackSpec? Step(Settings s, string outputDir, IEnumerable<string> potfiles, Action<FileStream>? afterWrite)
    {
        IReadOnlyList<byte[]> list = s.DontUsePasswordCache ? [] : Read(potfiles);
        if (list.Count == 0)
        {
            Delete(outputDir);
            return null;
        }
        var content = new MemoryStream();
        foreach (var p in list)
        {
            // Only a clean UTF-8 line without control bytes is written raw: the wordlist readers detect the encoding of the
            // whole file, and decode "$HEX[..]" lines. Everything else goes in as its hex form.
            content.Write(IsPlainLine(p) ? p : Encoding.ASCII.GetBytes(PasswordConfirmation.HexPlain(p)));
            content.WriteByte((byte)'\n');
        }
        var bytes = content.ToArray();
        string name = "known-passwords-" + Convert.ToHexString(SHA256.HashData(bytes))[..16].ToLowerInvariant();
        string outputPath = Path.Combine(outputDir, name + ".txt");
        // Named so Delete removes a temporary file an interrupted write left behind.
        string temporary = Path.Combine(outputDir, name + "." + Guid.NewGuid().ToString("N") + ".tmp.txt");
        try
        {
            if (!Complete(outputPath, bytes))
            {
                // A truncated file left by an older version is never reused.
                if (File.Exists(outputPath)) File.Delete(outputPath);
                var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
                if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                using (var f = new FileStream(temporary, options))
                {
                    f.Write(bytes);
                    f.Flush(true);
                    afterWrite?.Invoke(f);
                }
                try { File.Move(temporary, outputPath, overwrite: false); }
                catch (IOException) when (Complete(outputPath, bytes))
                {
                    // Written meanwhile by another run with the same content.
                    File.Delete(temporary);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            DebugLog.Warn("Cannot write the known passwords list: " + ex.Message);
            try { File.Delete(temporary); }
            catch (Exception cleanup) when (cleanup is IOException or UnauthorizedAccessException) { }
            return null;
        }
        return new AttackSpec
        {
            Kind = AttackKind.Dictionary, Rules = RulesPreset.AsIs, Dictionaries = [outputPath, null, null, null],
            Label = $"Passwords found earlier ({list.Count})",
        };
    }

    /// <summary>True when <paramref name="path"/> exists and holds exactly <paramref name="bytes"/>.</summary>
    private static bool Complete(string path, byte[] bytes)
    {
        var info = new FileInfo(path);
        return info.Exists && info.Length == bytes.Length && File.ReadAllBytes(path).AsSpan().SequenceEqual(bytes);
    }

    private static bool IsPlainLine(byte[] p)
    {
        if (p.AsSpan().StartsWith(new byte[] { 0xef, 0xbb, 0xbf })) return false;
        string text;
        try { text = new UTF8Encoding(false, true).GetString(p); }
        catch (DecoderFallbackException) { return false; }
        return !text.Any(char.IsControl) && !(text.StartsWith("$HEX[", StringComparison.Ordinal) && text.EndsWith(']'));
    }
}
