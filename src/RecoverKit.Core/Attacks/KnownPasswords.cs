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

    public static AttackSpec? Step(Settings s)
    {
        var potfiles = new List<string> { s.PotfilePath };
        try { potfiles.AddRange(Directory.EnumerateFiles(s.VolumePasswordCacheDir, "*.potfile").Order(StringComparer.Ordinal)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return Step(s, Path.Combine(Settings.AppDataDir, "known-passwords.txt"), potfiles);
    }

    public static AttackSpec? Step(Settings s, string outputPath, IEnumerable<string> potfiles)
    {
        if (s.DontUsePasswordCache) return null;
        var list = Read(potfiles).Where(p => !p.Contains((byte)'\n') && !p.Contains((byte)'\r')).ToList();
        if (list.Count == 0) return null;
        try
        {
            using var f = File.Create(outputPath);
            foreach (var p in list)
            {
                // The dictionary readers decode a "$HEX[..]" line, so a password that looks like one is written as its hex form.
                if (p.Length >= 6 && p.AsSpan().StartsWith("$HEX["u8) && p[^1] == (byte)']')
                    f.Write(Encoding.ASCII.GetBytes(PasswordConfirmation.HexPlain(p)));
                else f.Write(p);
                f.WriteByte((byte)'\n');
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
        return new AttackSpec
        {
            Kind = AttackKind.Dictionary, Rules = RulesPreset.AsIs, Dictionaries = [outputPath, null, null, null],
            Label = $"Passwords found earlier ({list.Count})",
        };
    }
}
