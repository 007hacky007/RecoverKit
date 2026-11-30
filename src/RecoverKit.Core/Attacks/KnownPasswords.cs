using System.Text;
using RecoverKit.Core.Hashcat;

namespace RecoverKit.Core.Attacks;

/// <summary>Passwords recovered earlier (potfile and volume password cache), tried first as a dictionary step.</summary>
public static class KnownPasswords
{
    /// <summary>The plain of every line (text after the last ':'), deduplicated by bytes, first-seen order.</summary>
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
            foreach (var line in lines)
            {
                string plain = line[(line.LastIndexOf(':') + 1)..].TrimEnd('\r');
                if (plain.Length == 0) continue;
                var bytes = PasswordConfirmation.PlainBytes(plain);
                if (bytes.Length == 0) continue;
                if (seen.Add(Convert.ToHexString(bytes))) result.Add(bytes);
            }
        }
        return result;
    }

    private static string ListPath => Path.Combine(Settings.AppDataDir, "known-passwords.txt");

    /// <summary>Removes the plaintext list; it must not outlive the password cache it came from.</summary>
    public static void Delete(Settings s) => Delete(ListPath);

    private static void Delete(string path)
    {
        try { File.Delete(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { DebugLog.Warn("Cannot remove the known passwords list: " + ex.Message); }
    }

    public static AttackSpec? Step(Settings s)
    {
        var potfiles = new List<string> { s.PotfilePath };
        try { potfiles.AddRange(Directory.EnumerateFiles(s.VolumePasswordCacheDir, "*.potfile").Order(StringComparer.Ordinal)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return Step(s, ListPath, potfiles);
    }

    public static AttackSpec? Step(Settings s, string outputPath, IEnumerable<string> potfiles)
    {
        IReadOnlyList<byte[]> list = s.DontUsePasswordCache ? [] : Read(potfiles);
        if (list.Count == 0)
        {
            Delete(outputPath);
            return null;
        }
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, Share = FileShare.None };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using var f = new FileStream(outputPath, options);
            foreach (var p in list)
            {
                // Line breaks cannot be written raw. The dictionary readers decode a "$HEX[..]" line, so a password that looks like one is written as its hex form.
                bool lineBreak = p.Contains((byte)'\n') || p.Contains((byte)'\r');
                if (lineBreak || (p.Length >= 6 && p.AsSpan().StartsWith("$HEX["u8) && p[^1] == (byte)']'))
                    f.Write(Encoding.ASCII.GetBytes(PasswordConfirmation.HexPlain(p)));
                else f.Write(p);
                f.WriteByte((byte)'\n');
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            DebugLog.Warn("Cannot write the known passwords list: " + ex.Message);
            return null;
        }
        return new AttackSpec
        {
            Kind = AttackKind.Dictionary, Rules = RulesPreset.AsIs, Dictionaries = [outputPath, null, null, null],
            Label = $"Passwords found earlier ({list.Count})",
        };
    }
}
