using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RecoverKit.Core.Attacks;

namespace RecoverKit.Core.History;

/// <summary>An attack step that ran to the end on a file without finding the password.</summary>
public sealed record ExhaustedStep(string Fingerprint, string Description, DateTime AtUtc, long RunId);

/// <summary>
/// A hash of exactly what an attack tests, so a step that already ran to the end on a file can be skipped.
/// When in doubt the result differs or is "" (never matches): a false match would skip a step that finds the password.
/// </summary>
public static class StepFingerprint
{
    /// <summary>Bump when code that generates candidates (masks, combinators, rule presets) changes what it tests.</summary>
    public const int CandidateEngineVersion = 1;

    /// <summary>Only attacks with a defined, repeatable candidate set; key searches and Stay attacks are not.</summary>
    public static bool Eligible(AttackSpec s) => s.Kind is AttackKind.Dictionary or AttackKind.Mask or AttackKind.BruteForce;

    /// <summary>
    /// Lowercase hex SHA-256 of the candidate-defining fields, or "" (never matches) when a referenced file cannot be
    /// resolved or read. Dictionaries and rules files are resolved like <see cref="AttackPlanner"/> does and hashed by content;
    /// rules presets that use a rule file are hashed by that file's content, the others by name plus the engine version.
    /// </summary>
    public static string Of(AttackSpec s, PlannerContext context, Func<string, string?> fileHash)
    {
        try { return Compute(s, context, fileHash); }
        catch (Exception e) when (e is AttackPlanException or ArgumentException or IOException or NotSupportedException or UnauthorizedAccessException)
        {
            return "";
        }
    }

    /// <summary>
    /// A cheap stamp of the files a step reads (resolved path, size, last write time; no hashing), taken when the step
    /// starts and compared when it ends, so a file changed in between (also across stop and resume) is noticed.
    /// Null when a file cannot be resolved or read.
    /// </summary>
    public static string? Stamp(AttackSpec s, PlannerContext context)
    {
        try
        {
            var parts = new List<string>();
            void Add(string path)
            {
                var info = new FileInfo(path);
                parts.Add(info.Exists ? $"{info.FullName}|{info.Length}|{info.LastWriteTimeUtc.Ticks}" : $"{info.FullName}|missing");
            }
            foreach (var d in s.Dictionaries)
            {
                if (string.IsNullOrWhiteSpace(d)) { parts.Add(""); continue; }
                if (AttackPlanner.ResolveDictionary(d, context) is not { } path) return null;
                Add(path);
            }
            if (s.Rules is RulesPreset.CustomFile or RulesPreset.Simple or RulesPreset.Advanced or RulesPreset.Complex)
                Add(AttackPlanner.ResolveRules(s, context));
            return string.Join('\n', parts);
        }
        catch (Exception e) when (e is AttackPlanException or ArgumentException or IOException or NotSupportedException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static string Compute(AttackSpec s, PlannerContext context, Func<string, string?> fileHash)
    {
        if (!Eligible(s)) return "";
        var buffer = new MemoryStream();
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            w.WriteNumber("engine", CandidateEngineVersion);
            w.WriteString("kind", s.Kind.ToString());
            w.WriteBoolean("caps", s.Caps);
            w.WriteBoolean("smalls", s.Smalls);
            w.WriteBoolean("digits", s.Digits);
            w.WriteBoolean("specials", s.Specials);
            w.WriteBoolean("useUserCharset", s.UseUserCharset);
            w.WriteString("userCharset", s.UserCharset);
            w.WriteString("alphabet", s.Alphabet);
            w.WriteNumber("min", s.MinLength);
            w.WriteNumber("max", s.MaxLength);
            w.WriteString("mask", s.Mask);
            w.WriteString("maskSymbol", s.MaskSymbol.ToString());
            w.WriteStartArray("customCharsets");
            foreach (var c in s.CustomCharsets) w.WriteStringValue(c);
            w.WriteEndArray();
            w.WriteString("hashcatMask", s.HashcatMask);
            w.WriteBoolean("increment", s.Increment);
            w.WriteString("rules", s.Rules.ToString());
            w.WriteStartArray("dictionaries");
            foreach (var d in s.Dictionaries)
            {
                if (string.IsNullOrWhiteSpace(d)) { w.WriteNullValue(); continue; }
                string? path = AttackPlanner.ResolveDictionary(d, context);
                string? h = path is null ? null : fileHash(path);
                if (h is null) return "";
                w.WriteStringValue(h);
            }
            w.WriteEndArray();
            if (s.Rules is RulesPreset.CustomFile or RulesPreset.Simple or RulesPreset.Advanced or RulesPreset.Complex)
            {
                string? h = fileHash(AttackPlanner.ResolveRules(s, context));
                if (h is null) return "";
                w.WriteString("rulesFile", h);
            }
            else w.WriteNull("rulesFile");
            w.WriteNumber("skipShorter", s.SkipShorterThan);
            w.WriteNumber("skipLonger", s.SkipLongerThan);
            w.WriteEndObject();
        }
        return Convert.ToHexString(SHA256.HashData(buffer.ToArray())).ToLowerInvariant();
    }
}
