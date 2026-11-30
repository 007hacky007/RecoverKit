# Folder Mode, History and Known Passwords Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the "Trying stdin" label, try previously found passwords first on every run, record every run in a SQLite history with a browsing window, and add an unattended folder mode.

**Architecture:** Pure, testable logic goes in `src/RecoverKit.Core` (known-passwords list, history store and recorder, folder queue and step choice); the App (`src/RecoverKit.App`, Avalonia) wires it into `MainWindow.RunAsync` and adds two windows. `RecoverySession` gains one event (`StepSkipped`) and one switch (`CallerOwnsPowerLimit`); its attack logic does not change.

**Tech Stack:** .NET 10, C#, Avalonia, xUnit, `Microsoft.Data.Sqlite` (new).

**Spec:** `docs/superpowers/specs/2026-11-30-folder-mode-and-history-design.md`

## Global Constraints

- UI text, docs, comments: plain hyphen-minus only, never Unicode dashes (tests already check messages this way, see `SmartAppControlTests.MessageNamesTheSettingAndUsesPlainHyphens`).
- Passwords and hashes never go to `DebugLog` in clear text.
- No change may skip a candidate an attack would have tried before (project rule: correctness before speed).
- Run the full suite on macOS and Windows before any push: `sh native/build.sh` then `DOTNET_ROLL_FORWARD=Major dotnet test tests/RecoverKit.Tests -c Release`.
- Commit messages: one short imperative line, no body, no trailers.
- Theme colors only via `Palette` brushes (light and dark themes).
- History on by default (`Settings.KeepHistory = true`); a database error is logged and never stops an attack.

## Review Focus

1. A password containing `:` or non-UTF-8 bytes in the potfile: the known-passwords list must still contain it exactly (Task 2 test `PlainAfterLastColonAndHexDecoded`).
2. A password containing a newline cannot go into a wordlist: it is skipped, not split into two words (Task 2 test `SkipsPasswordsWithLineBreaks`).
3. `history.db` locked or unwritable (second RecoverKit instance, read-only data folder): the attack still runs and finishes (Task 3 test `RecorderSwallowsStoreErrors`).
4. Folder with a file that disappears or becomes unreadable between scan and its turn: marked error, queue moves on (Task 6 test `MissingFileIsFileErrorNotEnvironmentError`).
5. Stop in the middle of a folder run, then reopen the same folder: finished files are not redone and the stopped file resumes (Task 6 test `ContinueSkipsFinishedItems`).

---

### Task 1: "Trying" names the dictionary for stdin-fed steps

**Files:**
- Modify: `src/RecoverKit.App/Views/MainWindow.cs:1376-1383` (`TryingText`), `:1349` and `:1155-1163` (StepStarted handler)
- Modify: `src/RecoverKit.App/Views/MainWindow.Live.cs:226`
- Modify: `src/RecoverKit.Core/Hashcat/HashcatStatus.cs` (`TryingText` moves here; the test project references Core only)
- Test: `tests/RecoverKit.Tests/TryingTextTests.cs` (new)

**Interfaces:**
- Produces: `public static string HashcatStatus.TryingText(HashcatStatus s, string? stepLabel)` (MainWindow calls it at both sites and drops its own copy); MainWindow field `string? _stepLabel` set from `StepStarted` description.

- [ ] **Step 1: Write the failing tests**

```csharp
[Theory]
[InlineData("STDIN")] [InlineData("stdin")] [InlineData("Pipe")] [InlineData("pipe")]
public void PipedBaseShowsTheStepLabel(string guessBase)
    => Assert.Equal("Dictionary: rockyou.txt, rules: Check words «as is»",
        TryingText(new HashcatStatus { GuessBase = guessBase, StatusText = "Running" }, "Dictionary: rockyou.txt, rules: Check words «as is»"));

[Fact]
public void PipedBaseKeepsTheRules()
    => Assert.Equal("Dictionary: a.txt + best64.rule",
        TryingText(new HashcatStatus { GuessBase = "STDIN", GuessMod = "/x/best64.rule" }, "Dictionary: a.txt"));

[Fact]
public void FileBaseIsUnchanged()
    => Assert.Equal("rockyou.txt", TryingText(new HashcatStatus { GuessBase = "/w/rockyou.txt" }, "Dictionary: rockyou.txt"));

[Fact]
public void PipedBaseWithoutLabelFallsBackToStatus()
    => Assert.Equal("Running", TryingText(new HashcatStatus { GuessBase = "STDIN", StatusText = "Running" }, null));
```

- [ ] **Step 2: Run, expect compile failure** (`dotnet test tests/RecoverKit.Tests -c Release --filter TryingTextTests`).
- [ ] **Step 3: Implement.** A guess base equal (ordinal, ignore case) to `stdin` or `pipe` counts as no base; then the base is `stepLabel`. Everything else as today. Store the description in `_stepLabel` in the `StepStarted` handler; pass it at both call sites; clear it in `ResetStatus`.
- [ ] **Step 4: Run the tests, expect PASS.**
- [ ] **Step 5: Commit** `git commit -m "Show the dictionary instead of stdin while trying"`

---

### Task 2: Known passwords list

**Files:**
- Create: `src/RecoverKit.Core/Attacks/KnownPasswords.cs`
- Modify: `src/RecoverKit.Core/Attacks/AttackSpec.cs` (add `Label`)
- Test: `tests/RecoverKit.Tests/KnownPasswordsTests.cs`

**Interfaces:**
- Produces:
  - `AttackSpec.Label { get; set; } : string?`; `Describe()` returns `Label` when it is non-empty; `Clone()` copies it (MemberwiseClone already does).
  - `public static class KnownPasswords`
    - `IReadOnlyList<byte[]> Read(IEnumerable<string> potfiles)`: plain = text after the LAST `:` of each line, `$HEX[..]` decoded to bytes, otherwise UTF-8 bytes; empty plains skipped; deduplicated by byte content, first-seen order; missing files ignored; IO errors ignored.
    - `AttackSpec? Step(Settings s)`: returns null when `s.DontUsePasswordCache` or the list is empty; otherwise writes the list to `Path.Combine(Settings.AppDataDir, "known-passwords.txt")` (one password per line, raw bytes, `\n`, passwords containing `\r` or `\n` skipped) and returns `new AttackSpec { Kind = AttackKind.Dictionary, Rules = RulesPreset.AsIs, Dictionaries = [path, null, null, null], Label = $"Passwords found earlier ({n})" }`.
    - Potfiles read: `s.PotfilePath` plus every `*.potfile` in `s.VolumePasswordCacheDir`.

- [ ] **Step 1: Write the failing tests** (use temp files, not the real AppData; give `Step` an overload `Step(Settings s, string outputPath, IEnumerable<string> potfiles)` that the public one calls)

```csharp
[Fact] public void PlainAfterLastColonAndHexDecoded()
{
    // lines: "hash:with:colons:secret", "h2:$HEX[613a62]", "h3:$HEX[ff00fe]"
    var list = KnownPasswords.Read([pot]);
    Assert.Equal(["secret", "a:b"], list.Take(2).Select(Encoding.UTF8.GetString));
    Assert.Equal(new byte[] { 0xff, 0x00, 0xfe }, list[2]);
}
[Fact] public void Deduplicates() // same plain on two lines and in two files -> one entry
[Fact] public void SkipsEmptyPlains()  // "h:" -> nothing
[Fact] public void SkipsPasswordsWithLineBreaks() // "h:$HEX[610a62]" -> not in the written file; file has the other words only
[Fact] public void NoStepWhenCacheDisabled() // DontUsePasswordCache = true -> null
[Fact] public void NoStepWhenNothingFound()  // empty potfile -> null
[Fact] public void StepIsLabelledWithCount() // 3 passwords -> Describe() == "Passwords found earlier (3)", Dictionaries[0] == outputPath
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** `KnownPasswords` and `AttackSpec.Label`. Hex decoding: reuse the `$HEX[` logic in `HashcatTool.DecodePlain` / `PasswordConfirmation.PlainBytes` (use `PlainBytes`, it returns bytes).
- [ ] **Step 4: Wire it into single-file runs.** In `MainWindow.StartWizard` (`MainWindow.cs:1124`), when not resuming, prepend `KnownPasswords.Step(_settings)` (when non-null) to `w.Steps` before `RunAsync`. A resumed session continues from its saved `StepIndex`, so a finished known-passwords step is not repeated. Log nothing extra: the step logs itself as "Step 1/N: Passwords found earlier (42)".
- [ ] **Step 5: Run the full Core tests, expect PASS.** Manually: open a file whose password is in the potfile under a different hash (e.g. two ZIPs with the same password): found in step 1.
- [ ] **Step 6: Commit** `git commit -m "Try passwords found earlier before other attacks"`

---

### Task 3: History store and recorder (Core)

**Files:**
- Modify: `src/RecoverKit.Core/RecoverKit.Core.csproj` (add `<PackageReference Include="Microsoft.Data.Sqlite" Version="10.0.*" />`; pin the exact current 10.0.x)
- Create: `src/RecoverKit.Core/History/HistoryStore.cs`, `src/RecoverKit.Core/History/HistoryRecorder.cs`
- Modify: `src/RecoverKit.Core/RecoverySession.cs` (add `StepSkipped` event, raise it at every "skipped" log at lines ~346, 361, 400, 476), `RecoverySession.Rar3.cs` (~71, 79, 88)
- Modify: `src/RecoverKit.Core/Settings.cs` (`public bool KeepHistory { get; set; } = true;`, `[JsonIgnore] public string HistoryPath => Path.Combine(AppDataDir, "history.db");`)
- Test: `tests/RecoverKit.Tests/HistoryStoreTests.cs`, `tests/RecoverKit.Tests/HistoryRecorderTests.cs`

**Interfaces:**
- Produces:
  - `RecoverySession.StepSkipped : event Action<int /*index*/, string /*description*/, string /*reason*/>`
  - `public enum StepResult { Running, Found, Exhausted, Stopped, Error, Skipped }`
  - `public sealed record HistoryStep(int Index, string Description, StepResult Result, string? Reason, long Tested, double Keyspace, double AverageSpeed, TimeSpan Duration)`
  - `public sealed record HistoryRun(long Id, string FileKey, string FileName, string FilePath, string Format, DateTime StartedUtc, DateTime? EndedUtc, SessionOutcome? Outcome, string? Error, bool FolderMode, string? Password, string? Key, string SettingsJson, IReadOnlyList<HistoryStep> Steps)` with computed `TimeSpan Duration` and `double AverageSpeed` (sum tested / sum step durations).
  - `public sealed class HistoryStore(string path)`: `long BeginRun(HistoryRun run)`, `void SaveSteps(long runId, IReadOnlyList<HistoryStep> steps)` (replace all steps of the run), `void EndRun(long runId, SessionOutcome outcome, string? error, string? password, string? key, DateTime endedUtc)`, `IReadOnlyList<HistoryRun> Runs(string? search = null, string? fileKey = null)` newest first, `void DeleteRun(long id)`, `void DeleteAll()`, `static string SettingsSnapshot(Settings s, IReadOnlyList<BackendDevice>? devices)` (JSON: Strategy, Workload, OptimizedKernels, HybridCpuGpu, GpuPowerLimit, Priority, device names in use). Creates the schema on first open (tables `run`, `step`, plus `PRAGMA user_version = 1`). One connection per call; no long-lived lock.
  - `public sealed class HistoryRecorder`: `static HistoryRecorder? Attach(RecoverySession session, Settings s, HistoryStore store, HashTarget target, string filePath, bool folderMode, IReadOnlyList<BackendDevice>? devices)` returns null when `!s.KeepHistory`. Subscribes to `StepStarted`, `StepSkipped`, `Status`. `void Finish(SessionResult result)`. Step rules: a new `StepStarted` closes the running step as `Exhausted`; `Status` updates the running step's `Tested = ProgressDone - ResumedFrom` and average speed `Tested / elapsed`; `Finish` closes the running step as Found (Found, KeyRecovered), Stopped, Error or Exhausted (NotFound); `FoundInCache` records no steps. Steps are saved at every boundary; Status updates are only kept in memory until the next boundary. Every store call is wrapped: on `SqliteException`, `IOException` or `UnauthorizedAccessException`, `DebugLog.Warn` once and stop recording for that run.

- [ ] **Step 1: Write the failing store tests** (temp db path)

```csharp
[Fact] public void RoundTripsARunWithSteps()  // BeginRun, SaveSteps(2 steps), EndRun(Found, password "Kaja1987") -> Runs() has 1 run, Password "Kaja1987", 2 steps in order
[Fact] public void SearchMatchesNameOrPath()   // runs for C:\a\x.zip and D:\b\y.pdf; Runs("y.p") -> 1; Runs("C:\\a") -> 1
[Fact] public void FilterByFileKey()
[Fact] public void NewestFirst()
[Fact] public void DeleteRunAndDeleteAll()
[Fact] public void PasswordWithUnicodeAndEmptyRoundTrips() // "žluťoučký" and "" both come back unchanged
```

- [ ] **Step 2: Write the failing recorder tests.** Drive a `RecoverySession` only through its events: give `HistoryRecorder` an internal constructor taking an event source interface `IRunEvents` (StepStarted, StepSkipped, Status) that `RecoverySession` implements, so tests can raise events without hashcat.

```csharp
[Fact] public void NextStepClosesPreviousAsExhausted()
[Fact] public void SkippedStepIsRecordedWithReason()
[Fact] public void FoundClosesRunningStepAsFoundAndStoresPassword()
[Fact] public void StoppedClosesRunningStepAsStopped()
[Fact] public void AverageSpeedIsTestedOverElapsed() // ProgressDone 1000, ResumedFrom 0, 10 s -> 100/s (inject a clock: Func<DateTime>)
[Fact] public void DisabledHistoryRecordsNothing() // KeepHistory = false -> Attach returns null, db file not created
[Fact] public void RecorderSwallowsStoreErrors() // store path in a non-existent read-only location -> Finish does not throw
```

- [ ] **Step 3: Run, expect FAIL.**
- [ ] **Step 4: Implement** store, recorder, `StepSkipped`, the two settings.
- [ ] **Step 5: Run, expect PASS, on macOS. Then check SQLite loads on Windows** (winbench VM: run the two test classes there; recipe in the project memory note) because the native `e_sqlite3` library is new.
- [ ] **Step 6: Commit** `git commit -m "Record attack runs in a history database"`

---

### Task 4: Record runs from the app; history setting

**Files:**
- Modify: `src/RecoverKit.App/Views/MainWindow.cs` `RunAsync` (`:1143`)
- Modify: `src/RecoverKit.App/Views/PreferencesWindow.cs` `OtherTab()` (`:498`), load (`:585`) and save (`:746`)
- Modify: `installer/build.ps1`, `macos/package.sh` only if the packaged app lacks the SQLite native library (check, see Step 3)

**Interfaces:**
- Consumes: `HistoryRecorder.Attach`, `HistoryRecorder.Finish`, `HistoryStore`, `Settings.KeepHistory`, `Settings.HistoryPath`.
- Produces: MainWindow field `readonly HistoryStore _history = new(Settings.HistoryPath-from-_settings)`.

- [ ] **Step 1: Wire the recorder.** In `RunAsync`, after the session events are attached: `var recorder = HistoryRecorder.Attach(session, _settings, _history, target, det.FilePath, folderMode: unattended, _devices);` and call `recorder?.Finish(result)` right after the result is known (also for the catch branch that builds an Error result).
- [ ] **Step 2: Preferences.** Other tab: checkbox "Keep attack history" bound to `KeepHistory`; button "Delete history..." asks "Delete the whole attack history? Passwords in the password cache are not affected." (Yes/No) then `_history.DeleteAll()`.
- [ ] **Step 3: Packaging check.** Build the macOS app (`sh macos/package.sh` with `ALLOW_MANAGED_ONLY=1` if needed) and confirm `libe_sqlite3.dylib` is in `Contents/MacOS` and ad-hoc signed (the loop at `package.sh:43` signs every file there). Build the MSI on the VM and confirm `e_sqlite3.dll` is installed next to `RecoverKit.exe`. The cleanup at `build.ps1:129-131` only touches the hashcat folder; leave it.
- [ ] **Step 4: Manual check:** run a short attack, stop it, run again to a find; `sqlite3 history.db "select * from run"` shows two runs with steps.
- [ ] **Step 5: Commit** `git commit -m "Keep attack history, with a setting to turn it off"`

---

### Task 5: History window

**Files:**
- Create: `src/RecoverKit.App/Views/HistoryWindow.cs`, `src/RecoverKit.Core/History/HistoryText.cs` (pure text helpers, testable from Core)
- Modify: `src/RecoverKit.App/Views/MainWindow.cs` (`BuildMenu` Tools list `:226`; `ShowDetectionInfo` `:992`)
- Test: `tests/RecoverKit.Tests/HistoryTextTests.cs`

**Interfaces:**
- Consumes: `HistoryStore.Runs/DeleteRun`, `HistoryRun`.
- Produces: `HistoryWindow(HistoryStore store, string? fileKey, Func<string, Task>? openFile)`; in Core `public static class HistoryText` with `string ResultText(HistoryRun r)` and `string TriedBeforeLine(IReadOnlyList<HistoryRun> runs)`; in the App `HistoryWindow.ResultBrush(HistoryRun r) -> IBrush`.

Behavior fixed by the spec:
- Columns: Date (local), File, Format, Result, Duration, Avg speed. Newest first; click a header to sort.
- Result: the password when found (`"(empty)"` for an empty one) in `Palette.SuccessBrush`; "Key recovered" in `SuccessBrush`; "Not found" in `Palette.ErrorBrush`; "Stopped" in `Palette.WarningBrush`; "Error" in `Palette.DimBrush`; a run with no end yet: "Interrupted" in `DimBrush`.
- Search box filters by file name or path (calls `Runs(search, fileKey)`).
- Details pane for the selected run: full path, settings (from `SettingsJson`, one line), the steps with tested count (`Fmt.Count`), average speed (`Fmt.Speed`) and result, the password with a Copy button; buttons Show in folder (`Platform.Reveal`), Open file (calls `openFile`, disabled when the file no longer exists or an attack runs), Delete run.
- Use a `ListBox` with a Grid item template and a header row; no new package.

- [ ] **Step 1: Write failing helper tests**

```csharp
[Fact] public void FoundShowsThePassword()      // Outcome Found, Password "Kaja1987" -> "Kaja1987"
[Fact] public void EmptyPasswordIsMarked()      // Found, "" -> "(empty)"
[Fact] public void NotFoundText()               // NotFound -> "Not found"
[Fact] public void UnfinishedRunIsInterrupted() // EndedUtc null -> "Interrupted"
[Fact] public void TriedBeforeSummary()         // 3 runs, last NotFound on 2026-11-28 -> "Tried before: 3 runs, last 28.11.2026, not found." (date in current culture short date)
```

- [ ] **Step 2: Run, expect FAIL.** **Step 3: Implement window and helpers.**
- [ ] **Step 4: Menu and log line.** Tools menu: "History..." (mac: "History..."; Windows: "_History...") opens the window for all files. In `ShowDetectionInfo`, when `KeepHistory` and `Runs(fileKey: SessionState.KeyFor(det.Target))` is non-empty, write `TriedBeforeLine(runs)` plus a link "Show history" (`WriteLink`) that opens the window filtered to that key.
- [ ] **Step 5: Run tests, expect PASS; manual check of both themes** (screenshot light and dark).
- [ ] **Step 6: Commit** `git commit -m "Add a history window"`

---

### Task 6: Folder queue logic (Core)

**Files:**
- Create: `src/RecoverKit.Core/Folder/FolderQueue.cs`, `src/RecoverKit.Core/Folder/FolderPlan.cs`
- Modify: `src/RecoverKit.Core/RecoverySession.cs` (extract power limit, see below)
- Test: `tests/RecoverKit.Tests/FolderQueueTests.cs`, `tests/RecoverKit.Tests/FolderPlanTests.cs`

**Interfaces:**
- Produces:
  - `public enum FolderItemState { Pending, Found, NotFound, Unlocked, Error, NotProtected, Unreadable }`
  - `public sealed class FolderItem { string Path; string? FileKey; string? Format; FolderItemState State; string? Message; }`
  - `public sealed class FolderQueue` (JSON-serializable): `string Folder`, `string Choice` (`FolderPlan.Automatic` or a scenario name or `FolderPlan.Custom`), `List<AttackSpec>? CustomSteps`, `List<FolderItem> Items`, `int Position`;
    `static FolderQueue Scan(string folder, Func<string, Detection> detect, CancellationToken ct)` (recursive, path order, ordinal ignore case; `detect` throwing `IOException`/`UnauthorizedAccessException` gives `Unreadable` with the message; `Target is null` gives `NotProtected`);
    `FolderItem? Next()` (first `Pending` at or after `Position`);
    `void Complete(FolderItem item, SessionResult r)` maps Found/FoundInCache to Found, KeyRecovered to Unlocked, NotFound to NotFound, Error to Error (with message), Stopped leaves it Pending;
    `static bool IsEnvironmentError(string? error)`: true for errors starting with `HashcatRunner.NoCpuDeviceMessage`, containing "No OpenCL, HIP or CUDA compatible platform" (ignore case), equal to `SmartAppControl.BlockedMessage`, or containing "did not start" (hashcat start timeout); an environment error leaves the item Pending and the run pauses;
    `void Save(string path)`, `static FolderQueue? Load(string path)`; path `Path.Combine(Settings.AppDataDir, "folder-queue.json")`;
    `(int Found, int NotFound, int Unlocked, int Errors, int Skipped, int Left) Counts()`.
  - `public static class FolderPlan`: `const string Automatic = "Automatic (each file's default scenario)"`, `const string Custom = "Custom steps"`;
    `IReadOnlyList<AttackSpec> StepsFor(FolderQueue q, HashTarget target, IReadOnlyList<Scenario> scenarios, AttackSpec? known)`: Automatic picks `scenarios.FirstOrDefault(s => s.DefaultFor.Contains(target.FormatId)) ?? scenarios[0]` (same rule as `WizardWindow.cs:117`); a named scenario uses its steps; Custom uses `CustomSteps` without `KeySearch`/`StayZip` kinds; steps are cloned; `known` is prepended when non-null;
    `bool SameSteps(IReadOnlyList<AttackSpec> a, IReadOnlyList<AttackSpec> b)`: compares `Describe()` of steps whose `Label` is null.
  - Power limit: move `RecoverySession.StartPowerLimitAsync` (`RecoverySession.cs:236`) to `public static Task<(PowerLimitSession? Session, bool Cancelled)> PowerLimitGate.StartAsync(Settings s, IReadOnlyList<BackendDevice>? devices, Func<PowerLimitRequest, Task<ElevationChoice>>? confirm, Action<LogKind, string>? log, CancellationToken ct)` in `src/RecoverKit.Core/Hashcat/PowerLimitGate.cs`; `RecoverySession` calls it unless `public bool CallerOwnsPowerLimit { get; set; }` is true. Behavior unchanged otherwise.

- [ ] **Step 1: Write failing tests**

```csharp
// FolderQueueTests (fake detect function, temp folder with nested subfolder)
[Fact] public void ScanIsRecursiveAndClassifies()            // a.zip (target), sub/b.txt (no target), c.bin (detect throws IOException) -> Pending, NotProtected, Unreadable
[Fact] public void CompleteMapsOutcomes()                    // Found, FoundInCache -> Found; KeyRecovered -> Unlocked; NotFound -> NotFound; Error("x") -> Error "x"; Stopped -> Pending
[Fact] public void EnvironmentErrorsAreRecognized()          // NoCpuDeviceMessage..., "... No OpenCL, HIP or CUDA compatible platform ...", SmartAppControl.BlockedMessage -> true; "Cannot read file" -> false
[Fact] public void MissingFileIsFileErrorNotEnvironmentError() // "Could not find file 'C:\\x.zip'." -> false
[Fact] public void ContinueSkipsFinishedItems()              // save with items Found, NotFound, Pending(pos 2); load; Next() -> third item
[Fact] public void RoundTripsCustomSteps()
// FolderPlanTests
[Fact] public void AutomaticUsesTheFormatDefault()           // target FormatId "PDF6" -> "Slow formats..." steps from LoadDefault()
[Fact] public void AutomaticFallsBackToFirstScenario()       // unknown FormatId -> scenarios[0]
[Fact] public void CustomDropsFormatSpecificSteps()          // CustomSteps [Dictionary, StayZip, KeySearch, Mask] -> [Dictionary, Mask]
[Fact] public void KnownStepComesFirst()
[Fact] public void SameStepsIgnoresKnownPasswordsCount()      // [Known(3), D] vs [Known(5), D] -> true; [D] vs [M] -> false
```

- [ ] **Step 2: Run, expect FAIL.** **Step 3: Implement**, including `PowerLimitGate` (existing tests touching the power limit must still pass).
- [ ] **Step 4: Run all tests, expect PASS.**
- [ ] **Step 5: Commit** `git commit -m "Add the folder queue and step choice"`

---

### Task 7: Folder mode in the app

**Files:**
- Create: `src/RecoverKit.App/Views/FolderWindow.cs` (setup dialog), `src/RecoverKit.App/Views/MainWindow.Folder.cs` (partial: run loop and strip)
- Modify: `src/RecoverKit.App/Views/MainWindow.cs`: `BuildMenu` File list (`:210`), drop handler (`:135-140`), `RunAsync` signature (`:1143`)

**Interfaces:**
- Consumes: Task 2 `KnownPasswords.Step`, Task 4 recorder wiring, Task 6 `FolderQueue`, `FolderPlan`, `PowerLimitGate`.
- Produces: `RunAsync(IReadOnlyList<AttackSpec> steps, SessionState? resume, string? badge = null, bool unattended = false) -> Task<SessionResult>`.

Behavior fixed by the spec:
- **Entry:** File > "Open Folder..." (mac) / "Open _Folder..." (Windows), idle-only; dropping a single folder on the window. If `folder-queue.json` exists for the same folder (path compare, ignore case on Windows) with items left, ask "Continue the previous run of this folder? (N files left)" Yes/No/Cancel; No rescans.
- **Setup window (`FolderWindow`):** scan with a progress line ("Checking 12 of 40 files..."), cancellable; list of files with format and state (Pending shown as "will attack"; NotProtected, Unreadable with reason); attack choice combo: `FolderPlan.Automatic` (default), each scenario from `LoadScenarios()`, `FolderPlan.Custom` ("Choose..." opens `WizardWindow` on the first Pending file and keeps its `Steps`); warning line when both `DontUsePasswordCache` and `!KeepHistory`: "Found passwords are kept only in the folder results while RecoverKit is open."; when only `DontUsePasswordCache`: "Passwords found in one file are not tried on the others (password cache is off)."; Start disabled with no Pending files.
- **Run loop (`RunFolderAsync`):** once at start: `PowerLimitGate.StartAsync` with the `PowerLimitWindow.AskAsync` confirm; dispose at the end. Per item: re-detect with `FormatDetector.Detect(path)` (no KeePass keyfile question; failure → Error with message); `ShowDetectionInfo(det)`; `steps = FolderPlan.StepsFor(queue, target, scenarios, KnownPasswords.Step(_settings))` (rebuilt per file, so passwords found in earlier files are included); resume `SessionState.Load` only when `FolderPlan.SameSteps(saved.Steps, steps)`; `result = await RunAsync(steps, resume, badge, unattended: true)` with `session.CallerOwnsPowerLimit = true` when unattended; `queue.Complete(item, result)` unless `IsEnvironmentError(result.Error)`; save the queue after each file; stop the loop on Stopped or environment error (environment error then opens `ShowDependenciesAsync(DepsTrigger.NeedCpu)` like single-file mode, `MainWindow.cs:1265`).
- **`unattended` in RunAsync:** no `PasswordFoundWindow`, no clipboard copy, no Dependencies page; `AutoDecrypt`, `ExecuteOnSuccess`, `ExecuteOnFail` unchanged.
- **Strip above the live view while running:** "Folder: <folder>   File 4 of 23: invoice.pdf   found 2  not found 1  left 19   [Show list]"; Show list opens the folder list (read-only `FolderWindow` view) with the password for found files (from history when on, else the in-memory result).
- **End:** summary in the log: "Folder finished: 2 found, 1 not found, 1 unlocked, 0 errors, 3 skipped." followed by one line per attacked file with its result; the queue file is deleted when nothing is Pending.

- [ ] **Step 1: Change `RunAsync` to return the result and take `unattended`;** single-file callers unchanged in behavior. Build, run all tests.
- [ ] **Step 2: Implement `FolderWindow` setup and the menu/drop entry.**
- [ ] **Step 3: Implement `RunFolderAsync`, the strip, the end summary.**
- [ ] **Step 4: End-to-end manual test on macOS** with a folder containing: `tests/RecoverKit.Tests/Fixtures` small ZIP, PDF and Office samples with short passwords (copy, do not modify fixtures), two files sharing one password, one plain text file, one subfolder. Expect: the second shared-password file is found in step 1 "Passwords found earlier"; text file listed as not protected; Stop mid-run then reopen the folder continues; history window shows every run with folder mode.
- [ ] **Step 5: Same on Windows (winbench VM)**, including an MSI build to check `e_sqlite3.dll`.
- [ ] **Step 6: Commit** `git commit -m "Add folder mode"`

---

### Task 8: Docs and changelog

**Files:**
- Modify: `README.md` (feature list: folder mode, history, passwords found earlier), `CHANGELOG.md` `[Unreleased]` (Added: folder mode, history window and setting, passwords found earlier tried first; Fixed: "Trying" showed stdin), `MainWindow.FeatureList()` (`MainWindow.cs:540`) if it lists features.

- [ ] **Step 1: Write the entries** (plain hyphens; no em or en dashes).
- [ ] **Step 2: Full test suite on macOS and Windows** (see Global Constraints), expect all PASS.
- [ ] **Step 3: Commit** `git commit -m "Document folder mode and history"`
