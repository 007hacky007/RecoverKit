using RecoverKit.Core.Native.Kernels;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.Formats;
using RecoverKit.Core.Attacks.Stay;
using RecoverKit.Core.Hashcat;
using RecoverKit.Core.Diagnostics;

namespace RecoverKit.Core;

public enum LogKind { Info, Step, Warning, Error, Success }

public enum SessionOutcome { Found, FoundInCache, NotFound, Stopped, Error, KeyRecovered }

public sealed record PossiblePassword(string Password, string Reason)
{
    [System.Text.Json.Serialization.JsonIgnore]
    public string DisplayPassword => HashcatTool.DecodePlain(Password);
}

public sealed class SessionResult
{
    public SessionOutcome Outcome { get; init; }
    public List<string> Passwords { get; init; } = new();
    public string? Error { get; init; }
    public List<PossiblePassword> PossiblePasswords { get; init; } = new();
    /// <summary>Key search: the recovered 40-bit RC4 key (hex).</summary>
    public string? Key { get; init; }

    /// <summary>Stay attack: the password-free decrypted copy written next to the archive, when any.</summary>
    public string? DecryptedCopy { get; init; }
}

/// <summary>Saved progress of an interrupted recovery, so it can continue later.</summary>
public sealed class SessionState
{
    public string FilePath { get; set; } = "";
    public string Key { get; set; } = "";
    public List<int> Modes { get; set; } = new();
    public List<AttackSpec> Steps { get; set; } = new();
    public int StepIndex { get; set; }
    public int ModeIndex { get; set; }
    public string HashcatSession { get; set; } = "";
    public bool Restorable { get; set; }
    /// <summary>Kernel choice for the saved step/mode. Null in older sessions, which resume without -O.</summary>
    public bool? UseOptimizedKernel { get; set; }
    public bool DictionaryPlanPending { get; set; }
    /// <summary>A RAR CPU candidate reached a compression construct the decoder could not check.</summary>
    public string? Rar3UnconfirmedReason { get; set; }
    public List<PossiblePassword> Rar3PossiblePasswords { get; set; } = new();
    public List<string> WpaPasswords { get; set; } = new();
    /// <summary>The steps as the user chose them, before the planner split any. Empty in older sessions.</summary>
    public List<AttackSpec> UserSteps { get; set; } = new();
    /// <summary>Parallel to <see cref="Steps"/>: the index in <see cref="UserSteps"/> each step came from. Empty in older sessions.</summary>
    public List<int> StepOrigins { get; set; } = new();
    /// <summary>Indices into <see cref="Steps"/> that the engine itself ran to the end without a find.</summary>
    public List<int> ConfirmedParts { get; set; } = new();
    /// <summary>
    /// Parallel to <see cref="UserSteps"/>: <see cref="History.StepFingerprint.Stamp"/> of each step's files when it
    /// first started, null before that. Empty in older sessions, which never confirm.
    /// </summary>
    public List<string?> UserStepStamps { get; set; } = new();
    /// <summary>A mode of the current step ended in a way that rules out an engine-confirmed end (kept across resume).</summary>
    public bool StepMissed { get; set; }
    public DateTime SavedUtc { get; set; }

    /// <summary>
    /// Records that the engine finished part <paramref name="stateIndex"/> of <see cref="Steps"/> without a find.
    /// True (once) when every part of its user step is now finished. Never true for sessions without origins.
    /// </summary>
    internal bool ConfirmPart(int stateIndex, out int userIndex)
    {
        userIndex = -1;
        if (StepOrigins.Count != Steps.Count || stateIndex < 0 || stateIndex >= Steps.Count) return false;
        int origin = StepOrigins[stateIndex];
        if (origin < 0 || origin >= UserSteps.Count || ConfirmedParts.Contains(stateIndex)) return false;
        ConfirmedParts.Add(stateIndex);
        for (int i = 0; i < Steps.Count; i++)
            if (StepOrigins[i] == origin && !ConfirmedParts.Contains(i)) return false;
        userIndex = origin;
        return true;
    }

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() } };

    public static string KeyFor(HashTarget t)
    {
        string identity = string.Join(',', t.Modes) + "|" + t.HashLines;
        if (t.VolumeCredentials is { } credentials) identity += "|" + credentials.Identity;
        // Targets whose hash line is only a placeholder for hashcat (oversized WinZip AES) are checked on the CPU against the
        // full line; they must not share a key with the history v1.12.0 recorded for the placeholder, which hashcat can never crack.
        if (t.FullHashLines is not null) identity += "|cpu-full";
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity)))[..16].ToLowerInvariant();
    }

    public static string PasswordCacheFor(Settings s, HashTarget t)
        => t.VolumeCredentials is null ? s.PotfilePath : Path.Combine(s.VolumePasswordCacheDir, KeyFor(t) + ".potfile");

    public static string PathFor(Settings s, string key) => Path.Combine(s.SessionsDir, key + ".session.json");

    public static SessionState? Load(Settings s, HashTarget t)
    {
        var p = PathFor(s, KeyFor(t));
        if (!File.Exists(p)) return t.LegacyZipTarget is { } old ? Load(s, old) : null;
        try { return JsonSerializer.Deserialize<SessionState>(File.ReadAllText(p), Json); }
        catch (JsonException) { return null; }
    }

    public void Save(Settings s)
    {
        lock (this)
        {
            SavedUtc = DateTime.UtcNow;
            File.WriteAllText(PathFor(s, Key), JsonSerializer.Serialize(this, Json));
        }
    }

    public static void Delete(Settings s, string key)
    {
        try { File.Delete(PathFor(s, key)); } catch (IOException) { }
        DictionaryKernelPlanner.Cleanup(s, key);
    }
}

/// <summary>Runs a list of attacks against a target with hashcat until the password is found.</summary>
public sealed partial class RecoverySession(HashcatTool? hashcat, Settings settings) : History.IRunEvents
{
    private readonly HashcatTool tool = hashcat!;
    public event Action<LogKind, string>? Log;
    public event Action<HashcatStatus>? Status;
    /// <summary>GPU temperature guard paused or resumed the attack.</summary>
    public event Action<Hashcat.ThermalEvent>? Thermal;
    /// <summary>(step index, step count, description, estimated candidates).</summary>
    public event Action<int, int, string, BigInteger>? StepStarted;
    /// <summary>(step index, description, reason): a step was left out; the same reason is logged.</summary>
    public event Action<int, string, string>? StepSkipped;
    /// <summary>(user step index, user step): the engine itself ran every part of the step to the end without a find.</summary>
    public event Action<int, AttackSpec>? StepExhausted;

    public IReadOnlyList<BackendDevice>? Devices { get; set; }

    /// <summary>A new session's state: the user steps with their origins, so engine-finished steps can be confirmed.</summary>
    private static SessionState NewState(string filePath, string key, List<int> modes, IReadOnlyList<AttackSpec> steps, bool planPending) => new()
    {
        FilePath = filePath, Key = key, Modes = modes, Steps = steps.ToList(), DictionaryPlanPending = planPending,
        UserSteps = steps.Select(s => s.Clone()).ToList(),
        StepOrigins = Enumerable.Range(0, steps.Count).ToList(),
        UserStepStamps = steps.Select(_ => (string?)null).ToList(),
    };

    /// <summary>Stamps the files of the user step that part <paramref name="si"/> comes from, the first time any part of it starts.</summary>
    private void StampUserStep(SessionState state, int si)
    {
        if (state.StepOrigins.Count != state.Steps.Count || state.UserStepStamps.Count != state.UserSteps.Count) return;
        int origin = state.StepOrigins[si];
        if (origin >= 0 && origin < state.UserSteps.Count && state.UserStepStamps[origin] is null)
            state.UserStepStamps[origin] = History.StepFingerprint.Stamp(state.UserSteps[origin], PlannerContext);
    }

    /// <summary>
    /// Called when the engine ran part <paramref name="si"/> of the state's steps to its end without a find. The part
    /// only counts when the user step's files are still the ones stamped when it started.
    /// </summary>
    private void ConfirmEngineEnd(SessionState state, int si)
    {
        int origin = state.StepOrigins.Count == state.Steps.Count ? state.StepOrigins[si] : -1;
        string? started = origin >= 0 && origin < state.UserStepStamps.Count && origin < state.UserSteps.Count ? state.UserStepStamps[origin] : null;
        if (started is null || started != History.StepFingerprint.Stamp(state.UserSteps[origin], PlannerContext))
        {
            if (started is not null) DebugLog.Warn($"Step {si + 1}: its dictionary or rules file changed since the step started; it is not recorded as exhausted.");
        }
        else if (state.ConfirmPart(si, out int user)) StepExhausted?.Invoke(user, state.UserSteps[user]);
        state.Save(settings);
    }

    /// <summary>
    /// Asked before RecoverKit requests administrator rights for the NVIDIA power limit, with the
    /// explanation to show. Without it (or on "without power limit") the attack runs unlimited.
    /// </summary>
    public Func<PowerLimitRequest, Task<ElevationChoice>>? ConfirmElevation { get; set; }

    /// <summary>
    /// The caller (a folder run) applied the GPU power limit for all its files itself, so RunAsync does
    /// not ask for it or set it again.
    /// </summary>
    public bool CallerOwnsPowerLimit { get; set; }

    public PlannerContext PlannerContext => new()
    {
        DataPath = settings.DataPath,
        HashcatDir = tool?.Directory,
        Hashcat = tool,
        DefaultDictionary = settings.DefaultDictionary,
        DeviceArguments = () => HashcatRunner.DeviceArguments(settings, Devices),
    };

    public async Task<SessionResult> RunAsync(HashTarget target, string filePath, IReadOnlyList<AttackSpec> steps,
        SessionState? resume, CancellationToken ct)
    {
        if (target.Modes.Count == 1 && target.Modes[0] is 9400 or 9500 or 9600)
        {
            var lines = target.HashLines.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var kernels = lines.Select(line => Native.NativeKernels.TryCreate(target.Modes[0], line)).OfType<Native.NativeKernel>().ToArray();
            if (kernels.Length > 0 && kernels.Length == lines.Length)
            {
                var confirm = target.ConfirmPassword;
                target.ConfirmPassword = password => kernels.Any(kernel => kernel.Verify(password)) && (confirm?.Invoke(password) ?? true);
            }
        }
        if (target.SevenZipCpu is not null) return await RunSevenZipCpuAsync(target, filePath, steps, resume, ct);
        if (target.Rar3File is not null)
            return await RunRar3FileAsync(target, filePath, steps, resume, ct);
        if (resume is not null && target.LegacyZipTarget is { } old && resume.Key == SessionState.KeyFor(old)) target = old;
        target.VolumeCredentials?.ValidateUnchanged();
        string key = SessionState.KeyFor(target);
        string potfile = SessionState.PasswordCacheFor(settings, target);
        string hashFile = Path.Combine(settings.SessionsDir, key + ".hash");
        await File.WriteAllTextAsync(hashFile, target.HashLines.Replace("\r\n", "\n").TrimEnd() + "\n", new UTF8Encoding(false), ct);

        // Without hashcat (CPU-only targets such as an oversized WinZip AES entry) there is no --show to read the cache with.
        if (resume is null && !settings.DontUsePasswordCache && tool is not null)
        {
            foreach (var mode in target.Modes)
            {
                bool preserveBytes = mode is 9400 or 9500 or 9600 || (mode is 12500 or 13000 or 10700 or 13600 or 22000 or 29331 || TrueCryptSha512Kernel.SupportsMode(mode)) && target.VolumeCredentials is null
                    && steps.Any(step => step.Kind == AttackKind.Dictionary);
                var cached = TrueCryptSha512Kernel.ConfirmHits(mode, target.HashLines, target.VolumeCredentials,
                    settings.ExtraArguments, target.ConfirmPassword) is { } confirm
                    ? await ConfirmedCacheAsync(mode, hashFile, potfile, target, confirm, preserveBytes)
                    : preserveBytes ? (await tool.ShowRawAsync(mode, hashFile, potfile, preserveBom: true))
                        .Select(raw => Native.HybridRunner.DictionaryPlain(PasswordConfirmation.PlainBytes(raw))).ToList()
                    : await tool.ShowAsync(mode, hashFile, potfile, target.VolumeCredentials);
                if (cached.Count > 0 && IsMultiNetworkWpa(target))
                {
                    var (code, remaining, _) = await tool.RunAsync(["--left", "--quiet", "-m", mode.ToString(), hashFile, "--potfile-path", potfile], TimeSpan.FromSeconds(30), ct: ct);
                    if (code != 0 || !string.IsNullOrWhiteSpace(remaining)) continue;
                }
                if (cached.Count > 0)
                {
                    DictionaryKernelPlanner.Cleanup(settings, key);
                    return new SessionResult { Outcome = SessionOutcome.FoundInCache, Passwords = cached };
                }
            }
        }

        var power = CallerOwnsPowerLimit ? (Session: null, Cancelled: false)
            : await PowerLimitGate.StartAsync(settings, Devices, ConfirmElevation, (kind, message) => Log?.Invoke(kind, message), ct);
        if (power.Cancelled)
        {
            var stopped = new SessionResult { Outcome = SessionOutcome.Stopped };
            await IncludeWpaPasswordsAsync(stopped, resume, target, hashFile, settings.DontUsePasswordCache
                ? Path.Combine(settings.SessionsDir, key + ".dictionary-networks.potfile") : potfile);
            return stopped;
        }
        try
        {
            var result = await RunStepsAsync(target, filePath, resume, key, potfile, hashFile, steps, ct);
            if (result.Outcome != SessionOutcome.Stopped) DictionaryKernelPlanner.Cleanup(settings, key);
            return result;
        }
        finally
        {
            if (power.Session is not null)
            {
                power.Session.Dispose();
                Log?.Invoke(LogKind.Info, "GPU power limit restored.");
            }
        }
    }

    /// <summary>
    /// Cached passwords for a target with a confirmation check: what hashcat's --show reports plus the
    /// lines RecoverKit wrote itself (--show gives one plaintext per hash, the last matching line), each
    /// checked again. Passwords cached before the check existed, or by hashcat elsewhere, may be false
    /// positives; they are dropped.
    /// </summary>
    private async Task<List<string>> ConfirmedCacheAsync(int mode, string hashFile, string potfile, HashTarget target, Func<byte[], bool> confirm, bool preserveBytes = false)
    {
        var (confirmed, rejected) = await ConfirmedCacheAsync(tool, mode, hashFile, potfile, target, confirm, preserveBytes);
        if (rejected > 0)
        {
            DebugLog.Info($"Password cache: {rejected} cached password(s) rejected by the confirmation check");
            Log?.Invoke(LogKind.Warning, TrueCryptSha512Kernel.SupportsMode(mode)
                ? $"Ignored {rejected} cached password(s) that failed the volume header check."
                : $"Ignored {rejected} cached password(s) for this archive: they open the attacked file " +
                  "but not the archive's other encrypted files (false positives).");
        }
        return confirmed;
    }

    internal static async Task<(List<string> Confirmed, int Rejected)> ConfirmedCacheAsync(HashcatTool tool, int mode, string hashFile,
        string potfile, HashTarget target, Func<byte[], bool> confirm, bool preserveBytes = false)
    {
        var raw = await tool.ShowRawAsync(mode, hashFile, potfile, preserveBom: preserveBytes);
        raw.AddRange(PasswordConfirmation.OwnEntries(potfile, target.HashLines.Replace("\r", "").Split('\n')[0]));
        var confirmed = new List<string>();
        int rejected = 0;
        foreach (var plain in raw.Distinct())
        {
            if (confirm(PasswordConfirmation.PlainBytes(plain)))
            {
                string pw = preserveBytes ? Native.HybridRunner.DictionaryPlain(PasswordConfirmation.PlainBytes(plain))
                    : HashcatTool.DecodePlain(plain, target.VolumeCredentials);
                if (!confirmed.Contains(pw)) confirmed.Add(pw);
            }
            else rejected++;
        }
        return (confirmed, rejected);
    }

    private static bool IsMultiNetworkWpa(HashTarget target)
        => target.Modes.Count == 1 && target.Modes[0] is 22000 or 22001 && target.HashLines.Trim().Contains('\n');

    private async Task<List<string>> ShowWpaPasswordsAsync(int mode, string hashFile, string potfile)
        => (await tool.ShowRawAsync(mode, hashFile, potfile, preserveBom: true))
            .Select(raw => Native.HybridRunner.DictionaryPlain(PasswordConfirmation.PlainBytes(raw))).Distinct().ToList();

    private async Task IncludeWpaPasswordsAsync(SessionResult result, SessionState? state, HashTarget target, string hashFile, string potfile)
    {
        if (!IsMultiNetworkWpa(target)) return;
        var found = new List<string>(state?.WpaPasswords ?? []);
        if (File.Exists(potfile))
        {
            try { found.AddRange(await ShowWpaPasswordsAsync(target.Modes[0], hashFile, potfile)); }
            catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException)
            { Log?.Invoke(LogKind.Warning, "Could not read the recovered network passwords: " + ex.Message); }
        }
        result.Passwords.AddRange(found.Where(p => p.Length > 0).Except(result.Passwords));
        if (state is not null)
            state.WpaPasswords = result.Passwords.Distinct().Take(target.HashLines.Count(c => c == '\n') + 1).ToList();
    }

    private async Task<SessionResult> RunStepsAsync(HashTarget target, string filePath, SessionState? resume, string key,
        string potfile, string hashFile, IReadOnlyList<AttackSpec> steps, CancellationToken ct)
    {
        var state = resume ?? NewState(filePath, key, target.Modes.ToList(), steps, planPending: true);
        bool retainNetworks = IsMultiNetworkWpa(target);
        string networkPotfile = retainNetworks && settings.DontUsePasswordCache
            ? Path.Combine(settings.SessionsDir, key + ".dictionary-networks.potfile") : potfile;
        bool deleteSession = false;
        async Task<SessionResult> FinishAsync(SessionResult result)
        {
            await IncludeWpaPasswordsAsync(result, state, target, hashFile, networkPotfile);
            if (result.Outcome == SessionOutcome.Stopped) state.Save(settings);
            if (deleteSession) SessionState.Delete(settings, key);
            if (result.Outcome == SessionOutcome.NotFound && result.Passwords.Count > 0)
                return new SessionResult { Outcome = SessionOutcome.Found, Passwords = result.Passwords, Key = result.Key, DecryptedCopy = result.DecryptedCopy };
            return result;
        }
        try { await DictionaryKernelPlanner.PrepareSessionAsync(state, target, tool, settings, Devices, PlannerContext, message => Log?.Invoke(LogKind.Info, message), ct); }
        catch (OperationCanceledException) { state.Save(settings); return await FinishAsync(new SessionResult { Outcome = SessionOutcome.Stopped }); }
        catch (Exception ex) when (ex is IOException or InvalidDataException or InvalidOperationException)
        { deleteSession = true; return await FinishAsync(new SessionResult { Outcome = SessionOutcome.Error, Error = ex.Message }); }
        var runner = new HashcatRunner(tool) { KnownDevices = Devices };
        runner.StatusReceived += s => Status?.Invoke(s);
        runner.OutputLine += l => { if (!settings.ReduceOutput) Log?.Invoke(LogKind.Info, l); };
        runner.GuardMessage += m => Log?.Invoke(LogKind.Warning, m);
        runner.Thermal += e => Thermal?.Invoke(e);
        var guard = HashcatRunner.GuardFor(settings, Devices);
        if (guard is not null) LogGuard(guard);
        var native = new Native.NativeRunner();
        native.StatusReceived += s => Status?.Invoke(s);
        native.OutputLine += l => { if (!settings.ReduceOutput) Log?.Invoke(LogKind.Info, l); };
        var hybrid = new Native.HybridRunner
        {
            Devices = Devices,
            GuardEvents = h =>
            {
                h.GuardMessage += m => Log?.Invoke(LogKind.Warning, m);
                h.Thermal += e => Thermal?.Invoke(e);
            },
        };
        hybrid.StatusReceived += s => Status?.Invoke(s);
        hybrid.OutputLine += l => { if (!settings.ReduceOutput) Log?.Invoke(LogKind.Info, l); };
        hybrid.Warning += m => Log?.Invoke(LogKind.Warning, m);

        string? stayKeysHex = null;   // Stay fast key search: recovered ZipCrypto cipher keys (hex)
        string? stayCopy = null;

        int stepsRun = 0, stepsNeedingCpu = 0;
        string? cpuOnlyReason = null;
        for (int si = state.StepIndex; si < state.Steps.Count; si++)
        {
            var spec = state.Steps[si];
            PreparedAttack attack;
            try
            {
                await DictionaryKernelPlanner.PreparePassAsync(spec.DictionaryKernel, message => Log?.Invoke(LogKind.Info, message), ct, settings.ExtraArguments, tool,
                    spec.DictionaryKernel is { RuleExpanded: true } ? HashcatRunner.DeviceArguments(settings, Devices) : null);
                attack = AttackPlanner.Prepare(spec, target, PlannerContext);
            }
            catch (OperationCanceledException) { state.Save(settings); return await FinishAsync(new SessionResult { Outcome = SessionOutcome.Stopped }); }
            catch (Exception ex) when (ex is IOException or InvalidDataException or InvalidOperationException)
            { deleteSession = true; return await FinishAsync(new SessionResult { Outcome = SessionOutcome.Error, Error = ex.Message }); }
            catch (AttackPlanException ex)
            {
                Log?.Invoke(LogKind.Warning, $"Step {si + 1}/{state.Steps.Count} skipped: {ex.Message}");
                StepSkipped?.Invoke(si, spec.Describe(), ex.Message);
                continue;
            }

            if (spec.Kind == AttackKind.KeySearch)
            {
                var ks = await KeySearchStepAsync(runner, target, hashFile, key, si, state, attack, resume, ct);
                if (ks is not null) return await FinishAsync(ks);
                continue;
            }

            if (spec.Kind == AttackKind.StayZip)
            {
                if (!settings.TryStayZipAttack)
                {
                    Log?.Invoke(LogKind.Info, $"Step {si + 1}/{state.Steps.Count} skipped: the fast key search is disabled in Preferences.");
                    StepSkipped?.Invoke(si, attack.Description, "the fast key search is disabled in Preferences.");
                    continue;
                }
                StepStarted?.Invoke(si, state.Steps.Count, attack.Description, attack.Keyspace);
                Log?.Invoke(LogKind.Step, $"Step {si + 1}/{state.Steps.Count}: {attack.Description} - {attack.Keyspace:N0} candidates");
                state.StepIndex = si;
                state.ModeIndex = 0;
                state.HashcatSession = "";
                state.Restorable = false;

                StayStepOutcome stay;
                try
                {
                    stay = await StayZipStep.RunAsync(target, filePath, settings, (k, m) => Log?.Invoke(k, m), ct);
                }
                catch (OperationCanceledException)
                {
                    state.Save(settings);
                    return await FinishAsync(new SessionResult { Outcome = SessionOutcome.Stopped, Key = stayKeysHex, DecryptedCopy = stayCopy });
                }

                if (stay.Keys is { } stayKeys)
                {
                    stayKeysHex = StayZipStep.KeysHex(stayKeys);
                    stayCopy = stay.DecryptedCopy;
                }
                continue;   // keys in hand: keep going, the password attacks may still find the actual password
            }

            // A WPA-PMK Generator table used as the dictionary: test its precomputed PMKs (hashcat 22001).
            PmkTable? pmkTable = target.FormatId == "WPAH" && spec.Kind == AttackKind.Dictionary
                ? PmkTable.TryOpen(AttackPlanner.ResolveDictionary(spec.Dictionaries[0], PlannerContext)) : null;
            if (pmkTable is not null)
            {
                var essids = target.HashLines.Replace("\r", "").Split('\n', StringSplitOptions.RemoveEmptyEntries)
                    .Select(l => l.Split('*')).Where(f => f.Length > 5).Select(f => f[5].ToLowerInvariant()).ToHashSet();
                string tableSsid = Convert.ToHexString(pmkTable.Ssid).ToLowerInvariant();
                if (!essids.Contains(tableSsid))
                {
                    string pmkReason = $"the PMK table was made for SSID \"{System.Text.Encoding.UTF8.GetString(pmkTable.Ssid)}\", not this network.";
                    Log?.Invoke(LogKind.Warning, $"Step {si + 1}/{state.Steps.Count} skipped: {pmkReason}");
                    StepSkipped?.Invoke(si, attack.Description, pmkReason);
                    continue;
                }
                string list = Path.Combine(settings.SessionsDir, key + ".pmklist");
                long count = pmkTable.WritePmkWordlist(list);
                var pa = new PreparedAttack { Description = $"Precomputed PMK table {Path.GetFileName(pmkTable.Path)}", Keyspace = count };
                pa.Args.AddRange(["-a", "0", list]);
                attack = pa;
            }

            int startMode = si == state.StepIndex ? state.ModeIndex : 0;
            // Engine-confirmed end: every needed mode ended exhausted, no hit. Earlier modes of a resumed step
            // already ended exhausted (the step only moves to the next mode after the default branch below); any
            // reason they did not count is kept in the saved StepMissed. Multi-network WPA steps test only the
            // networks not yet cracked, so they never count.
            if (startMode == 0) state.StepMissed = false;
            bool engineEnded = startMode > 0;
            if (retainNetworks) state.StepMissed = true;
            for (int mi = startMode; mi < state.Modes.Count; mi++)
            {
                if (spec.DictionaryKernel is { RuleExpanded: true, Modes: { } rescueModes } && !rescueModes.Contains(state.Modes[mi])) continue;
                int mode = pmkTable is not null ? 22001 : state.Modes[mi];
                // Apply measured choices to this step only. Preferences and their explicit limits stay intact.
                var runSettings = settings;
                bool checkBytes = false;
                var mask = Native.MaskSpace.FromHashcatArgs(attack.Args);
                int measuredLength = mask?.MaxLength ?? 0;
                if (target.VolumeCredentials is null)
                {
                    try
                    {
                        var profile = resume is null && measuredLength > 0
                            ? await PerformanceCalibration.EnsureAsync(tool, settings, Devices ?? [], mode, measuredLength,
                                (double)attack.Keyspace, message => Log?.Invoke(LogKind.Info, message), ct)
                            : PerformanceProfiles.Load();
                        PerformanceProfiles.Invalidate(profile, PerformanceProfiles.CpuFingerprint, PerformanceProfiles.GpuFingerprint(tool, Devices ?? []));
                        runSettings = ProfileSettings.ForAttack(settings, profile, Devices ?? [], mode, measuredLength, target.HashLines, (double)attack.Keyspace, maskAttack: mask is not null);
                        if (resume is null && target.ZipCheckBytes is { } filter && target.ZipPartial?.Method != 0
                            && HashcatRunner.EffectiveAttackMode(attack, runSettings.ExtraArguments) is 0 or 3 && attack.Stdin is null)
                            profile = await PerformanceCalibration.EnsureZipAsync(tool, runSettings, Devices ?? [], mode, target.HashLines,
                                filter, message => Log?.Invoke(LogKind.Info, message), ct);
                        checkBytes = target.ZipCheckBytes is not null && target.ZipPartial?.Method != 0
                            && (resume is not null
                                ? File.Exists(HashcatRunner.ZipFilterStateFile(settings.SessionsDir, resume.HashcatSession))
                                : ZipCheckBytesTarget.IsFaster(profile, runSettings, Devices ?? [], mode));
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                        state.StepIndex = si;
                        state.ModeIndex = mi;
                        state.Restorable = false;
                        state.Save(settings);
                        return await FinishAsync(new SessionResult { Outcome = SessionOutcome.Stopped });
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    { Log?.Invoke(LogKind.Warning, "Performance profile is unavailable; using preferences."); }
                }
                if (resume is { Restorable: true } && si == resume.StepIndex && mi == resume.ModeIndex)
                    runSettings = ProfileSettings.PreserveResumeEngine(runSettings, mode, settings.SessionsDir, resume.HashcatSession);
                using var cpuSelection = ProfileSettings.CpuSelection(runSettings, mode);
                int attackMode = HashcatRunner.EffectiveAttackMode(attack, runSettings.ExtraArguments);
                checkBytes &= attackMode is 0 or 3 && attack.Stdin is null;
                bool resumeDictionary = resume is not null && si == resume.StepIndex && mi == resume.ModeIndex
                    && File.Exists(Native.ZipDictionaryRunner.RestoreFile(runSettings.SessionsDir, resume.HashcatSession));
                bool zipKernelsMissing = false;
                bool partialCpu = target.ZipPartial is { } partial && (!checkBytes && partial.Method == 0
                    || resumeDictionary
                    || runSettings.Strategy == DeviceStrategy.CpuOnly || Devices is not null && HashcatRunner.ActiveGpus(runSettings, Devices).Count == 0
                    || !checkBytes && (zipKernelsMissing = !HashcatKernels.EnsureFor(tool, mode, attackMode)));
                bool oversizedAesCpu = target.FullHashLines is not null && mode == 13600;
                bool cpuOnlyTarget = partialCpu || oversizedAesCpu;
                var nativePlan = Native.NativeRunner.Plan(mode, target.CpuHashLines, attack, runSettings, Devices,
                    ignoreGpu: cpuOnlyTarget, credentials: target.VolumeCredentials, partial: target.ZipPartial);
                bool cpuDictionary = cpuOnlyTarget && runSettings.UseNativeCpuEngine
                    && string.IsNullOrWhiteSpace(runSettings.ExtraArguments) && Native.ZipDictionaryRunner.CanRun(attack);
                if (cpuOnlyTarget)
                {
                    // The GPU kernels are the fast path for a large compressed entry; say why they are not used.
                    string? why = partialCpu && zipKernelsMissing ? HashcatKernels.UnavailableReason(tool) : null;
                    if (nativePlan is null && !cpuDictionary)
                    {
                        string needsCpu = oversizedAesCpu
                            ? "This large WinZip AES file exceeds hashcat's hash limit and needs the built-in CPU engine for this attack. Enable it in Preferences and use a brute-force, mask, or plain dictionary attack without rules or extra hashcat options."
                            : "This large ZIP file needs the built-in CPU engine for this attack. Enable it in Preferences and use a brute-force, mask, or plain dictionary attack without rules or extra hashcat options.";
                        cpuOnlyReason ??= why is null ? needsCpu : why + " " + needsCpu;
                        stepsNeedingCpu++;
                        Log?.Invoke(LogKind.Warning, $"Step {si + 1}/{state.Steps.Count} skipped: {cpuOnlyReason}");
                        StepSkipped?.Invoke(si, attack.Description, cpuOnlyReason);
                        state.StepMissed = true;
                        break;
                    }
                    if (why is not null && mi == startMode) Log?.Invoke(LogKind.Warning, why);
                    Log?.Invoke(LogKind.Info, oversizedAesCpu
                        ? "This large WinZip AES entry exceeds hashcat's hash limit; using the built-in CPU engine."
                        : target.ZipPartial!.Method == 0
                            ? "This large file is not compressed; using the built-in CPU engine so the password cannot be missed among header matches."
                            : "RecoverKit's ZIP GPU kernels are unavailable for this attack; using the built-in CPU engine to check the whole file.");
                }
                // With a GPU: hashcat on the GPUs and the built-in engine on the CPU, each on its own part.
                bool resumeHybridDictionary = resume is { Restorable: true } && si == resume.StepIndex && mi == resume.ModeIndex
                    && Native.DictionaryAttack.Parse(attack.Args) is not null
                    && File.Exists(Native.HybridRunner.RestoreFile(runSettings.SessionsDir, resume.HashcatSession));
                var hybridPlan = nativePlan is null && !cpuDictionary && pmkTable is null
                    ? Native.HybridRunner.Plan(mode, target.CpuHashLines, attack, runSettings, Devices, target.VolumeCredentials, target.ZipPartial, resumeHybridDictionary) : null;
                // A planned optimized wordlist pass keeps hashcat on its own: the optimized kernel numbers
                // words differently, so the CPU engine cannot share the range.
                if (hybridPlan?.Dictionary is not null && spec.DictionaryKernel is { Optimized: true }) hybridPlan = null;
                // A pre-dictionary-hybrid session keeps its original hashcat restore numbering and engine.
                if (hybridPlan?.Dictionary is not null && resume is { Restorable: true } && si == resume.StepIndex && mi == resume.ModeIndex
                    && File.Exists(HashcatRunner.RestoreFile(runSettings.SessionsDir, resume.HashcatSession))
                    && !File.Exists(Native.HybridRunner.RestoreFile(runSettings.SessionsDir, resume.HashcatSession))) hybridPlan = null;
                // A deferred wordlist's restore position must never be applied to the original dictionary.
                bool restartHybridDictionary = resumeHybridDictionary && hybridPlan is null;
                if (restartHybridDictionary) Cleanup(resume!.HashcatSession);
                if (nativePlan is null && hybridPlan is null && runSettings.HybridCpuGpu && Native.HybridRunner.CpuAddsTooLittle(runSettings, Devices, mode)
                    && Native.NativeRunner.Plan(mode, target.CpuHashLines, attack, runSettings, Devices, ignoreGpu: true,
                        credentials: target.VolumeCredentials, partial: target.ZipPartial) is not null)
                    Log?.Invoke(LogKind.Info, $"The CPU added less than a quarter of the GPU's speed in the last hybrid attack on this format, " +
                                              "and on an integrated GPU it slows the GPU down: hashcat runs alone.");
                if (runSettings.PerformanceChoice is not null || runSettings.CpuPerformanceChoice is not null || runSettings.GpuPerformanceChoice is not null || runSettings.ZipGpuPerformanceChoice is not null)
                    Log?.Invoke(LogKind.Info, ProfileSettings.Explain(runSettings, Devices ?? [], nativePlan is not null, hybridPlan is not null));
                string restoreFile = cpuDictionary
                    ? Native.ZipDictionaryRunner.RestoreFile(runSettings.SessionsDir, resume?.HashcatSession ?? "")
                    : nativePlan is not null
                        ? Native.NativeRunner.RestoreFile(runSettings.SessionsDir, resume?.HashcatSession ?? "")
                        : hybridPlan is not null
                            ? Native.HybridRunner.RestoreFile(runSettings.SessionsDir, resume?.HashcatSession ?? "")
                            : HashcatRunner.RestoreFile(runSettings.SessionsDir, resume?.HashcatSession ?? "");
                bool restore = (attack.CanRestore || cpuDictionary) && !restartHybridDictionary && resume is not null && si == resume.StepIndex && mi == resume.ModeIndex && resume.Restorable
                               && File.Exists(restoreFile);
                if (resume is { Restorable: true } && si == resume.StepIndex && mi == resume.ModeIndex && !restore && spec.DictionaryKernel?.StreamRules != true)
                    Log?.Invoke(LogKind.Warning, "The saved engine cannot resume this step with the current settings; starting the step again.");
                string session = restore ? resume!.HashcatSession : $"rk_{key}_{si}_{mi}";
                if (resume is null) File.Delete(HashcatRunner.ZipFilterStateFile(settings.SessionsDir, session));

                StampUserStep(state, si);
                StepStarted?.Invoke(si, state.Steps.Count, attack.Description + (state.Modes.Count > 1 ? $" [mode {mode}]" : ""), attack.Keyspace);
                Log?.Invoke(LogKind.Step, $"Step {si + 1}/{state.Steps.Count}: {attack.Description}" +
                                          (state.Modes.Count > 1 ? $" (hashcat mode {mode})" : "") +
                                          (restore ? " - resuming" : $" - {attack.Keyspace:N0} candidates"));
                foreach (var n in attack.Notes) Log?.Invoke(LogKind.Warning, n);

                bool optimizedAllowed = runSettings.OptimizedKernels && runSettings.PerformanceChoice?.Optimized != false
                    && runSettings.GpuPerformanceChoice?.Optimized != false && OptimizedDictionaryBackendAllowed(mode, attack, runSettings, Devices, OperatingSystem.IsMacOS());
                bool optimized;
                try
                {
                    optimized = nativePlan is null && !cpuDictionary && hybridPlan?.Dictionary is null && await SelectOptimizedKernelAsync(tool, mode, attack, optimizedAllowed,
                        restore, state.UseOptimizedKernel, runSettings.ExtraArguments, ct, spec.DictionaryKernel?.Optimized,
                        (done, total) => Log?.Invoke(LogKind.Info, $"Checking word lengths ... {(total > 0 ? 100.0 * done / total : 100):F0}%"));
                }
                catch (OperationCanceledException)
                {
                    state.StepIndex = si;
                    state.ModeIndex = mi;
                    state.HashcatSession = session;
                    state.UseOptimizedKernel = null;
                    state.Restorable = false;
                    state.Save(settings);
                    return await FinishAsync(new SessionResult { Outcome = SessionOutcome.Stopped });
                }
                state.UseOptimizedKernel = optimized;
                state.StepIndex = si;
                state.ModeIndex = mi;
                state.HashcatSession = session;
                state.Restorable = cpuDictionary || attack.CanRestore;
                state.Save(settings);

                var request = new RunRequest
                {
                    Mode = mode,
                    HashFile = hashFile,
                    Attack = attack,
                    SessionName = session,
                    SessionDir = settings.SessionsDir,
                    Restore = restore,
                    Settings = runSettings,
                    UseOptimizedKernel = optimized,
                    VolumeCredentials = target.VolumeCredentials,
                    PasswordCachePath = retainNetworks ? networkPotfile : potfile,
                    SessionPasswordCache = retainNetworks,
                    Guard = HashcatRunner.GuardFor(runSettings, Devices),
                    ConfirmPassword = pmkTable is null ? TrueCryptSha512Kernel.ConfirmHits(mode, target.HashLines,
                        target.VolumeCredentials, runSettings.ExtraArguments, target.ConfirmPassword) : null,
                    RequiresPartialZipKernel = target.ZipPartial is not null,
                    ZipCheckBytes = checkBytes && nativePlan is null && !cpuDictionary ? target.ZipCheckBytes : null,
                };
                stepsRun++;
                var result = cpuDictionary
                    ? await new Native.ZipDictionaryRunner { Status = s => Status?.Invoke(s) }.RunAsync(target, request, ct)
                    : nativePlan is { } np
                        ? await native.RunAsync(np.Kernel, np.Space, target.CpuHashLines, request, ct)
                        : hybridPlan is { } hp
                            ? await hybrid.RunAsync(hp, target.CpuHashLines, request, tool, ct)
                            : await runner.RunAsync(request, ct);

                // hashcat refuses some modes on Apple GPUs (e.g. PKZIP 17200 family): run the built-in CPU engine instead.
                if (nativePlan is null && hybridPlan is null && result.Outcome == RunOutcome.Error && HashcatRunner.IsGpuRefusal(result.Error, mode)
                    && Native.NativeRunner.Plan(mode, target.CpuHashLines, attack, runSettings, Devices, ignoreGpu: true,
                        credentials: target.VolumeCredentials, partial: target.ZipPartial) is { } fallback)
                {
                    Log?.Invoke(LogKind.Warning, $"hashcat cannot run hash mode {mode} on this GPU; using the built-in CPU engine instead.");
                    request = request with { Restore = false };
                    result = await native.RunAsync(fallback.Kernel, fallback.Space, target.CpuHashLines, request, ct);
                }
                else if (result.Outcome == RunOutcome.Error && HashcatRunner.IsGpuRefusal(result.Error, mode)
                    && target.ZipPartial is not null && settings.UseNativeCpuEngine
                    && string.IsNullOrWhiteSpace(settings.ExtraArguments) && Native.ZipDictionaryRunner.CanRun(attack))
                {
                    Log?.Invoke(LogKind.Warning, "hashcat cannot check this ZIP file on the GPU; using the built-in CPU engine for the dictionary.");
                    request = request with { Restore = false };
                    state.Restorable = true;
                    result = await new Native.ZipDictionaryRunner { Status = s => Status?.Invoke(s) }.RunAsync(target, request, ct);
                }

                if (spec.DictionaryKernel is not { Pass: 2 } and not { RuleExpanded: true } && result.LastStatus is { TotalSpeed: > 0 } ls)
                    settings.SpeedByMode[mode] = ls.TotalSpeed;

                var stepPasswords = retainNetworks
                    ? result.RawPasswords.Select(raw => Native.HybridRunner.DictionaryPlain(PasswordConfirmation.PlainBytes(raw))).Distinct().ToList()
                    : result.Passwords;
                // Preserve partial hits across passes and stops. A 22001 potfile alone cannot
                // reconstruct the PMKs or their table passwords because it omits plaintexts.
                if (retainNetworks)
                    state.WpaPasswords = state.WpaPasswords
                        .Concat(pmkTable is null ? stepPasswords : stepPasswords.Select(pmkTable.PasswordFor).OfType<string>())
                        .Where(p => p.Length > 0)
                        .Distinct().Take(target.HashLines.Count(c => c == '\n') + 1).ToList();

                switch (result.Outcome)
                {
                    case RunOutcome.Cracked:
                        var found = stepPasswords;
                        if (retainNetworks) found = found.Concat(await ShowWpaPasswordsAsync(mode, hashFile, networkPotfile)).Distinct().ToList();
                        deleteSession = true;
                        Cleanup(session);
                        if (pmkTable is not null)   // hashcat reports the PMK; map it back to its password
                            found = found.Select(p => pmkTable.PasswordFor(p) ?? p).ToList();
                        if (retainNetworks) found = found.Where(p => p.Length > 0).Concat(state.WpaPasswords).Distinct().ToList();
                        return await FinishAsync(new SessionResult { Outcome = SessionOutcome.Found, Passwords = found, Key = stayKeysHex, DecryptedCopy = stayCopy });
                    case RunOutcome.Aborted:
                        state.Save(settings);
                        return await FinishAsync(new SessionResult { Outcome = SessionOutcome.Stopped });
                    case RunOutcome.Error:
                        Log?.Invoke(LogKind.Error, result.Error ?? "hashcat failed.");
                        if (hybridPlan?.Dictionary is null || !File.Exists(Native.HybridRunner.RestoreFile(runSettings.SessionsDir, session)))
                        {
                            deleteSession = true;
                            Cleanup(session);
                        }
                        return await FinishAsync(new SessionResult { Outcome = SessionOutcome.Error, Error = result.Error });
                    default:
                        // Extra hashcat arguments (--limit, -j, ...) can change what is tested; they are not in the fingerprint.
                        if (result.Outcome == RunOutcome.Exhausted && result.Passwords.Count == 0 && result.RawPasswords.Count == 0
                            && string.IsNullOrWhiteSpace(runSettings.ExtraArguments) && string.IsNullOrWhiteSpace(settings.ExtraArguments)) engineEnded = true;
                        else state.StepMissed = true;
                        Log?.Invoke(LogKind.Info, retainNetworks && result.Passwords.Count > 0
                            ? $"Step {si + 1} finished; continuing with the remaining networks."
                            : $"Step {si + 1} finished, password not found ({result.LastStatus?.ProgressDone ?? 0:N0} candidates tested).");
                        Cleanup(session);
                        if (spec.DictionaryKernel is { Pass: 1, TailPath: not null })
                        {
                            state.StepIndex = si + 1;
                            state.ModeIndex = 0;
                            state.Restorable = false;
                            state.UseOptimizedKernel = null;
                            state.Save(settings);
                        }
                        break;
                }
            }
            if (engineEnded && !state.StepMissed) ConfirmEngineEnd(state, si);
        }
        deleteSession = true;
        if (stepsRun == 0 && stepsNeedingCpu > 0 && stayKeysHex is null)
            return await FinishAsync(new SessionResult { Outcome = SessionOutcome.Error, Error = cpuOnlyReason });
        return await FinishAsync(stayKeysHex is null
            ? new SessionResult { Outcome = SessionOutcome.NotFound }
            : new SessionResult { Outcome = SessionOutcome.KeyRecovered, Key = stayKeysHex, DecryptedCopy = stayCopy });
    }

    /// <summary>
    /// Key search step: all 2^40 RC4 keys (collider #1) unless the key cache has it, then a password
    /// that derives the same key (collider #2). Returns a final result, or null to go on with the next step.
    /// </summary>
    private async Task<SessionResult?> KeySearchStepAsync(HashcatRunner runner, HashTarget target, string hashFile, string key, int si,
        SessionState state, PreparedAttack attack, SessionState? resume, CancellationToken ct)
    {
        var modes = KeySearch.ModesFor(target.FormatId)!.Value;
        string hashLine = target.HashLines.Replace("\r", "").Split('\n', StringSplitOptions.RemoveEmptyEntries)[0].Trim();
        string? rc4 = settings.DontUseKeyCache ? null : KeyCache.Lookup(settings.KeyCachePath, hashLine);

        async Task<RunResult?> Run(int mode, string file, PreparedAttack a, int subIndex)
        {
            string session = $"rk_{key}_{si}_k{subIndex}";
            bool restore = resume is not null && si == resume.StepIndex && resume.ModeIndex == subIndex && resume.Restorable
                           && File.Exists(HashcatRunner.RestoreFile(settings.SessionsDir, session));
            bool optimized = await SelectOptimizedKernelAsync(tool, mode, a, settings.OptimizedKernels,
                restore, state.UseOptimizedKernel);
            state.UseOptimizedKernel = optimized;
            state.StepIndex = si;
            state.ModeIndex = subIndex;
            state.HashcatSession = session;
            state.Restorable = true;
            state.Save(settings);
            StepStarted?.Invoke(si, state.Steps.Count, a.Description, a.Keyspace);
            Log?.Invoke(LogKind.Step, $"Step {si + 1}/{state.Steps.Count}: {a.Description}" + (restore ? " - resuming" : $" - {a.Keyspace:N0} candidates"));
            var r = await runner.RunAsync(new RunRequest
            {
                Mode = mode, HashFile = file, Attack = a, SessionName = session, SessionDir = settings.SessionsDir,
                Restore = restore, Settings = settings, UseOptimizedKernel = optimized,
                Guard = HashcatRunner.GuardFor(settings, Devices),
            }, ct);
            if (r.Outcome is RunOutcome.Cracked or RunOutcome.Exhausted) Cleanup(session);
            return r;
        }

        if (rc4 is not null)
            Log?.Invoke(LogKind.Info, "Encryption key for this document was recovered earlier; searching for a password that produces it.");
        else
        {
            var r1 = await Run(modes.KeyMode, hashFile, attack, 0);
            switch (r1!.Outcome)
            {
                case RunOutcome.Aborted: state.Save(settings); return new SessionResult { Outcome = SessionOutcome.Stopped };
                case RunOutcome.Error:
                    SessionState.Delete(settings, key);
                    return new SessionResult { Outcome = SessionOutcome.Error, Error = r1.Error };
                case RunOutcome.Exhausted:
                    Log?.Invoke(LogKind.Warning, "The whole range of keys was checked but a valid one was not found.");
                    return null;
            }
            rc4 = r1.RawPasswords.Select(KeySearch.KeyHex).FirstOrDefault(k => k is { Length: 10 });
            if (rc4 is null) return new SessionResult { Outcome = SessionOutcome.Error, Error = "hashcat reported an unexpected key format." };
            if (!settings.DontUseKeyCache) KeyCache.Store(settings.KeyCachePath, hashLine, rc4);
            Log?.Invoke(LogKind.Success, "Encryption key recovered.");    // the key itself is in the result, never in the log
        }

        // Collider #2: a password that derives this key opens the document in its usual application.
        string file2 = Path.Combine(settings.SessionsDir, key + ".key.hash");
        await File.WriteAllTextAsync(file2, hashLine + ":" + rc4 + "\n", ct);
        var r2 = await Run(modes.PasswordMode, file2, KeySearch.EquivalentPasswordAttack(modes.MaxPasswordLength), 1);
        switch (r2!.Outcome)
        {
            case RunOutcome.Cracked:
                SessionState.Delete(settings, key);
                return new SessionResult { Outcome = SessionOutcome.Found, Passwords = r2.Passwords, Key = rc4 };
            case RunOutcome.Aborted:
                state.Save(settings);
                return new SessionResult { Outcome = SessionOutcome.Stopped, Key = rc4 };
            default:
                SessionState.Delete(settings, key);
                return new SessionResult { Outcome = SessionOutcome.KeyRecovered, Key = rc4, Error = r2.Error };
        }
    }

    private void LogGuard(ThermalGuard g)
    {
        var parts = new List<string>();
        if (g.TemperatureGuard)
        {
            var source = GpuTemperature.External;
            parts.Add($"pauses the GPU at {g.Limit} °C and resumes at {g.ResumeBelow} °C" +
                      (source is not null ? $" (temperature from {source.Name})" : ""));
        }
        if (g.DutyPercent < 100) parts.Add($"lets the GPU work {g.DutyPercent}% of the time");
        Log?.Invoke(LogKind.Info, "GPU guard: " + string.Join("; ", parts) + ".");
    }

    internal static bool OptimizedDictionaryBackendAllowed(int mode, PreparedAttack attack, Settings runSettings,
        IReadOnlyList<BackendDevice>? devices, bool isMacOS)
    {
        if (!HashcatRunner.MustAvoidAppleOpenCl(mode, isMacOS) || runSettings.Strategy == DeviceStrategy.CpuOnly
            || Native.MaskSpace.FromHashcatArgs(attack.Args) is not null) return true;
        // Apple's OpenCL missed wordlist candidates; these runs go through Metal
        // (HashcatRunner.MetalOnlyArguments), so every active GPU needs a Metal device.
        var gpus = HashcatRunner.ActiveGpus(runSettings, devices);
        return gpus.Count > 0 && gpus.All(d => d.IsMetal || devices!.Any(m => m.IsMetal && (m.AliasOf == d.Id || d.AliasOf == m.Id)));
    }

    /// <summary>
    /// Selects the kernel once per attack, or reuses its saved choice on resume. A null attack
    /// selects for hashcat's benchmark mask. Unknown limits and unbounded candidate sources use pure.
    /// </summary>
    public static async Task<bool> SelectOptimizedKernelAsync(HashcatTool tool, int mode, PreparedAttack? attack,
        bool enabled, bool restore = false, bool? savedChoice = null, string? extraArguments = null, CancellationToken ct = default,
        bool? plannedChoice = null, Action<long, long>? scanProgress = null)
    {
        if (restore) return savedChoice ?? false;
        if (!enabled) return false;
        int attackMode = attack is null ? 3 : HashcatRunner.EffectiveAttackMode(attack, null);
        // Extra arguments may change rules, encodings or the candidate source after preparation.
        if (attackMode != 3 && !string.IsNullOrWhiteSpace(extraArguments)) return false;
        if (plannedChoice is bool planned) return planned;
        var info = await tool.ModeInfoAsync(mode, attackMode, ct);
        if (attack is null && info?.BenchmarkMask is { } mask)
        {
            attack = new PreparedAttack { Description = "Benchmark", Args = { "-a", "3" } };
            if (info.BenchmarkCharset1 is { Length: > 0 } cs && cs != "N/A") attack.Args.AddRange(["-1", cs]);
            attack.Args.Add(mask);
        }
        if (attack is null || attack.Stdin is not null || info is not { HasOptimizedKernel: true, OptimizedPasswordLenMax: > 0 }) return false;
        if (attackMode == 3) return CanUseOptimizedKernel(info, attack);
        return await OptimizedCandidateBounds.MaximumAsync(attack, ct, tool.Directory, scanProgress) is { } maximum && maximum <= info.OptimizedPasswordLenMax;
    }

    internal static bool CanUseOptimizedKernel(HashModeInfo? info, PreparedAttack attack)
        => info is { HasOptimizedKernel: true, OptimizedPasswordLenMax: > 0 }
           && attack.Stdin is null
           && Native.MaskSpace.FromHashcatArgs(attack.Args) is { } mask
           && mask.MaxLength <= info.OptimizedPasswordLenMax;

    private void Cleanup(string session)
    {
        foreach (var f in new[] { HashcatRunner.RestoreFile(settings.SessionsDir, session), HashcatRunner.OutFile(settings.SessionsDir, session),
                                  Native.NativeRunner.RestoreFile(settings.SessionsDir, session),
                                  Native.ZipDictionaryRunner.RestoreFile(settings.SessionsDir, session),
                                  Native.HybridRunner.RestoreFile(settings.SessionsDir, session),
                                  HashcatRunner.ZipFilterStateFile(settings.SessionsDir, session),
                                  Path.Combine(settings.SessionsDir, session + ".headers.hash"),
                                  Native.HybridRunner.LeftoverFile(settings.SessionsDir, session) })
            try { File.Delete(f); } catch (IOException) { }
    }
}
