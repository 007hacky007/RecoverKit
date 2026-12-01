# Skip, No Repeated Attacks, Intel Arc Sensors, Guarded Benchmark Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Folder mode can skip a file by hand or after a time limit; attacks that already ran to the end on a file are skipped by default; Intel Arc temperatures (plus power and fan) are read on Windows; every benchmark row is measured with the user's guard in force and says when the guard throttled it.

**Architecture:** Core gets a step fingerprint, an engine-confirmed "step exhausted" event from `RecoverySession`, a schema v2 history with an `exhausted` table and a file hash cache, a `RepeatCheck` that filters steps, two Intel `ITemperatureSource`s behind a fakeable native API, and a guarded example-hash speed probe. The App wires them into the wizard, the folder setup and strip, the live view, Preferences and the benchmark.

**Tech Stack:** .NET 10, C#, Avalonia, Microsoft.Data.Sqlite, xUnit, P/Invoke (IGCL `ControlLib.dll`, Level Zero `ze_loader.dll`).

**Spec:** `docs/superpowers/specs/2026-12-01-skip-repeat-intel-design.md`

## Global Constraints

- Plain hyphen-minus only in UI text, docs, comments and commit messages; no Unicode dashes.
- Commit messages: one short imperative line, no body, no trailers, no AI attribution.
- Tests reference `RecoverKit.Core` only; App code is verified by build plus the manual checks named in the task.
- Test command: `dotnet test tests/RecoverKit.Tests -c Release --filter <Name>`; full suite `dotnet test tests/RecoverKit.Tests -c Release` must pass on macOS and on Windows (winbench VM) before any push.
- Correctness before speed: when unsure whether an attack already ran to the end, run it.
- Native sensor code never throws out of a source and never hangs: missing DLL, missing export, error code or implausible value means "no reading".
- Native DLLs load only from the Windows system directory (`Environment.SpecialFolder.System`), never through the DLL search path.
- History schema goes from `user_version` 1 to 2 with existing rows kept.
- Step kinds eligible for the repeat check: `Dictionary`, `Mask`, `BruteForce`. `KeySearch` and `StayZip` are never skipped by it.
- `CandidateEngineVersion` starts at 1.

## Review Focus

- A dictionary edited in place (same path, same size, new content and new last-write time) must not match the earlier fingerprint. Test in Task 1.
- A step stopped by Skip or the time limit and later resumed to the end counts as exhausted; a step only stopped never does. Test in Task 2.
- A step that ends early for a reason other than the engine running out (CPU-only skip `break`, planner exception, rescue-mode `continue` that leaves modes unrun, RAR3 "possible password" limit) is never confirmed. Test in Task 2.
- On macOS, Linux and Windows machines without Intel drivers, Intel source detection returns null without exceptions. Test in Task 6.
- Skip pressed while the next file is still being detected or prepared (before the session starts) keeps the queue consistent: that file is marked skipped, not left Pending and not attacked. Covered by the `FolderQueue.Skip` test in Task 5 and the manual check in Task 5.

---

### Task 1: Step fingerprint, file hash cache, history schema v2

**Files:**
- Create: `src/RecoverKit.Core/History/StepFingerprint.cs`
- Modify: `src/RecoverKit.Core/History/HistoryStore.cs`
- Test: `tests/RecoverKit.Tests/StepFingerprintTests.cs`, `tests/RecoverKit.Tests/HistoryStoreTests.cs`

**Interfaces:**
- Produces:
  - `public static class StepFingerprint { public const int CandidateEngineVersion = 1; public static bool Eligible(AttackSpec s); public static string Of(AttackSpec s, Func<string, string?> fileHash); }` returns lowercase hex SHA-256. `fileHash(path)` returns the content hash or null when the file cannot be read; a null for any referenced file makes `Of` return `""` (meaning "do not match").
  - `public sealed record ExhaustedStep(string Fingerprint, string Description, DateTime AtUtc, long RunId);`
  - `HistoryStore.FileHash(string path) -> string?` (SHA-256 hex of the contents, cached in table `file_hash(path TEXT PRIMARY KEY, size INTEGER, mtime_utc TEXT, sha256 TEXT)` keyed on path, reused only when size and last-write time both match).
  - `HistoryStore.MarkExhausted(long runId, string fileKey, string fingerprint, string description, DateTime atUtc)` into table `exhausted(file_key TEXT, fingerprint TEXT, description TEXT, at_utc TEXT, run_id INTEGER)` with index on `(file_key, fingerprint)`.
  - `HistoryStore.Exhausted(string fileKey) -> IReadOnlyList<ExhaustedStep>`, newest first.
  - `DeleteRun` also deletes that run's `exhausted` rows; `DeleteAll` empties `exhausted` and `file_hash`.

- [ ] **Step 1: Write the failing tests**

```csharp
[Fact] public void SameSpecGivesSameFingerprint()        // two equal Mask specs -> equal, non-empty
[Fact] public void LabelAndKernelChoiceDoNotChangeIt()   // Label = "x", DictionaryKernel = new() { Pass = 2 } -> unchanged
[Fact] public void EveryCandidateFieldChangesIt()        // Theory over Caps, Smalls, Digits, Specials, UseUserCharset, UserCharset,
                                                         // Alphabet, MinLength, MaxLength, Mask, MaskSymbol, CustomCharsets[0],
                                                         // HashcatMask, Increment, Rules, RulesFile, Dictionaries[1], SkipShorterThan, SkipLongerThan
[Fact] public void DictionaryContentChangesIt()          // same path, hash "a" vs "b" -> differ
[Fact] public void DictionaryPathDoesNotMatter()         // path1 vs path2, same hash -> equal
[Fact] public void UnreadableFileGivesEmpty()            // fileHash returns null -> ""
[Fact] public void KeySearchAndStayAreNotEligible()      // Eligible == false for KeySearch, StayZip; true for Dictionary, Mask, BruteForce
// HistoryStoreTests
[Fact] public void FileHashIsCachedUntilFileChanges()    // write file, hash; rewrite with same size different bytes and touch mtime -> new hash
[Fact] public void ExhaustedRowsRoundTripAndDeleteWithRun()
[Fact] public void Version1DatabaseMigratesKeepingRuns() // create v1 schema by hand with one run, open with new store -> run still listed, user_version 2
```

- [ ] **Step 2: Run them to verify they fail**

Run: `dotnet test tests/RecoverKit.Tests -c Release --filter "StepFingerprintTests|HistoryStoreTests"`
Expected: FAIL, `StepFingerprint` and `FileHash` do not exist.

- [ ] **Step 3: Implement `StepFingerprint.Of`**

Canonical form: a UTF-8 JSON object with the fields listed in the Theory above, in a fixed order, plus `"engine": CandidateEngineVersion`, with each `Dictionaries[i]` and `RulesFile` replaced by `fileHash(resolved path)` (empty slots stay null). Dictionary and rules paths are resolved the way `AttackPlanner.ResolveDictionary` does, so a bare name and its full path give the same hash. The known-passwords step needs no special case because its file is hashed like any dictionary.

- [ ] **Step 4: Implement the schema v2 migration and the three store methods**

`SchemaVersion = 2`. `EnsureSchema` creates the v1 tables if they are missing, then for a version below 2 adds `file_hash` and `exhausted` in the same transaction.

- [ ] **Step 5: Run the tests to verify they pass**

Run: `dotnet test tests/RecoverKit.Tests -c Release --filter "StepFingerprintTests|HistoryStoreTests"`
Expected: PASS.

- [ ] **Step 6: Commit**

`git commit -m "Add step fingerprints and exhausted step history"`

---

### Task 2: Engine-confirmed step exhaustion

**Files:**
- Modify: `src/RecoverKit.Core/RecoverySession.cs` (SessionState and `RunStepsAsync`), `src/RecoverKit.Core/RecoverySession.Rar3.cs`, `src/RecoverKit.Core/RecoverySession.SevenZip.cs`, `src/RecoverKit.Core/Attacks/DictionaryKernelPlanner.cs` (`PrepareSessionAsync`), `src/RecoverKit.Core/History/HistoryRecorder.cs`
- Test: `tests/RecoverKit.Tests/StepExhaustionTests.cs`, `tests/RecoverKit.Tests/HistoryRecorderTests.cs`

**Interfaces:**
- Consumes: Task 1 `StepFingerprint`, `HistoryStore.FileHash`, `HistoryStore.MarkExhausted`.
- Produces:
  - `SessionState.UserSteps: List<AttackSpec>` (the steps as passed to `RunAsync`), `SessionState.StepOrigins: List<int>` (parallel to `Steps`: which user step each one came from), `SessionState.ConfirmedParts: List<int>` (indices into `Steps` that the engine finished). Sessions saved before this change have empty lists and never raise the event.
  - `IRunEvents` gains `event Action<int, AttackSpec>? StepExhausted;` with the user step index and the user step. `RecoverySession` implements it.
  - `internal static bool SessionState.ConfirmPart(int stateIndex, out int userIndex)` adds the part and returns true when every `Steps` index with that origin is now confirmed.

- [ ] **Step 1: Write the failing tests**

`ConfirmPart` is pure logic on `SessionState`. Test it directly:

```csharp
[Fact] public void SinglePartStepIsConfirmedAtOnce()          // origins [0,1], ConfirmPart(0) -> true, userIndex 0
[Fact] public void SplitStepNeedsAllParts()                  // origins [0,0,0,1]; ConfirmPart(0) false, (1) false, (2) true
[Fact] public void ConfirmedPartsSurviveSaveAndLoad()        // ConfirmPart(0) on origins [0,0], Save, Load, ConfirmPart(1) -> true
[Fact] public void OldSessionWithoutOriginsNeverConfirms()   // StepOrigins empty -> false
```

`HistoryRecorderTests` (with the existing fake `IRunEvents`):

```csharp
[Fact] public void StepExhaustedWritesFingerprintRow()       // raise StepExhausted(0, maskSpec) -> store.Exhausted(fileKey) has 1 row, fingerprint == StepFingerprint.Of(maskSpec, store.FileHash)
[Fact] public void IneligibleOrUnreadableStepIsNotWritten()  // KeySearch spec, or a dictionary path that does not exist -> 0 rows
[Fact] public void StoppedStepWritesNothing()                // StepStarted then Finish(Stopped) -> 0 rows
```

- [ ] **Step 2: Run them to verify they fail**

Run: `dotnet test tests/RecoverKit.Tests -c Release --filter "StepExhaustionTests|HistoryRecorderTests"`
Expected: FAIL.

- [ ] **Step 3: Record origins**

- `RunStepsAsync` on a new state sets `UserSteps = steps` and `StepOrigins = 0..n-1`.
- `DictionaryKernelPlanner.PrepareSessionAsync` rebuilds `StepOrigins` alongside the new `steps` list: every spec it adds (the step itself, `PlanAsync` passes, `AddRescued` extras) carries the origin of the input spec at index `i`.
- `FolderPlan` and the App pass steps unchanged.

- [ ] **Step 4: Raise `StepExhausted` only on an engine end**

In each engine path, call `state.ConfirmPart(si, out int u)`, raise `StepExhausted(u, state.UserSteps[u])` when it returns true, then `state.Save(settings)`.

- **hashcat/native/hybrid path:** only when every mode `mi` of step `si` ended in the `default:` (exhausted) branch of the result switch. Track a `bool allModesExhausted` per step, set false on:
  - the CPU-only `break`;
  - any `continue` that leaves a needed mode unrun (except the rescue-mode `continue`, whose modes are not needed by design);
  - PMK-table and other skips.
- **Not raised for:** `KeySearch` and `StayZip` steps, and the `AttackPlanException` skip.
- **RAR3:** only when `result.Outcome == RunOutcome.Exhausted` and no new possible passwords were added in that step.
- **7-Zip:** only when the step's run returned `RunOutcome.Exhausted`.

- [ ] **Step 5: Write exhausted rows from `HistoryRecorder`**

`HistoryRecorder` subscribes to `StepExhausted` and stores the row with `fileKey = SessionState.KeyFor(target)`, the user step's `Describe()`, `clock()`, and `StepFingerprint.Of(spec, _store.FileHash)`. It skips the row when the spec is not `Eligible` or the fingerprint is `""`. The write goes through `Safe`.

- [ ] **Step 6: Run the tests to verify they pass, then the full suite**

Run: `dotnet test tests/RecoverKit.Tests -c Release --filter "StepExhaustionTests|HistoryRecorderTests"`, then `dotnet test tests/RecoverKit.Tests -c Release`
Expected: PASS; full suite green except the known local `DictionaryHybridTests.FirstGpuOutfilePasswordDoesNotLoseItsBom`.

- [ ] **Step 7: Commit**

`git commit -m "Record attacks the engine finished without a find"`

---

### Task 3: Repeat check and its log lines (Core)

**Files:**
- Create: `src/RecoverKit.Core/History/RepeatCheck.cs`
- Modify: `src/RecoverKit.Core/History/HistoryText.cs`
- Test: `tests/RecoverKit.Tests/RepeatCheckTests.cs`, `tests/RecoverKit.Tests/HistoryTextTests.cs`

**Interfaces:**
- Consumes: Task 1 store methods and `StepFingerprint`.
- Produces:
  - `public sealed record RepeatPlan(IReadOnlyList<AttackSpec> Kept, IReadOnlyList<(AttackSpec Step, ExhaustedStep Earlier)> Skipped, IReadOnlyList<ExhaustedStep> OtherFailures) { public bool AllSkipped => Kept.Count == 0 && Skipped.Count > 0; }`
  - `public static RepeatPlan RepeatCheck.Apply(IReadOnlyList<AttackSpec> steps, string fileKey, HistoryStore store, bool repeatFailed)`. With `repeatFailed`, or with history unreadable (any exception except fatal ones, logged to DebugLog), it returns every step kept and empty lists. `OtherFailures` holds the exhausted rows whose fingerprints match none of the steps, deduplicated by fingerprint, newest first.
  - `HistoryText.SkippedLine(AttackSpec step, ExhaustedStep earlier) -> string`: "Skipped: {step.Describe()}, already ran to the end on this file on {date} without finding the password."
  - `HistoryText.OtherAttacksLine(IReadOnlyList<ExhaustedStep> others) -> string`: "Tried before with other attacks, not found: {desc} ({date}), ..."; at most 5 entries, then ", and N more"; `""` when empty.
  - `HistoryText.AllTriedLine` = "Every chosen attack already ran to the end on this file without finding the password. Tick \"Repeat attacks that already failed\" to run them again."
  - Dates use `ToLocalTime().ToString("d", CultureInfo.CurrentCulture)`, as `TriedBeforeLine` does.

- [ ] **Step 1: Write the failing tests**

```csharp
[Fact] public void ExhaustedStepIsSkipped()               // MarkExhausted(fp of mask) -> Kept excludes it, Skipped has it
[Fact] public void OtherFileKeyDoesNotCount()
[Fact] public void RepeatFailedKeepsEverything()
[Fact] public void AllStepsExhaustedMeansAllSkipped()
[Fact] public void KeySearchIsNeverSkipped()              // even with a forged row for its Of() value
[Fact] public void UnmatchedRowsBecomeOtherFailures()     // row for dictionary A, steps = mask -> OtherFailures has A once
[Fact] public void BrokenDatabaseKeepsEverything()        // store path is a directory -> all kept, no throw
// HistoryTextTests
[Fact] public void SkippedLineText()
[Fact] public void OtherAttacksLineCapsAtFive()           // 7 rows -> 5 listed + ", and 2 more"
```

- [ ] **Step 2: Run them to verify they fail**

Run: `dotnet test tests/RecoverKit.Tests -c Release --filter "RepeatCheckTests|HistoryTextTests"`
Expected: FAIL.

- [ ] **Step 3: Implement `RepeatCheck.Apply` and the three `HistoryText` methods**

- [ ] **Step 4: Run the tests to verify they pass**

Run: `dotnet test tests/RecoverKit.Tests -c Release --filter "RepeatCheckTests|HistoryTextTests"`
Expected: PASS.

- [ ] **Step 5: Commit**

`git commit -m "Skip attacks that already failed on a file"`

---

### Task 4: Repeat check in the app (single file and folder)

**Files:**
- Modify: `src/RecoverKit.App/Views/WizardWindow.cs`, `src/RecoverKit.App/Views/MainWindow.cs` (`StartWizard` near line 1171, `ShowTriedBefore` near line 1047), `src/RecoverKit.App/Views/FolderWindow.cs`, `src/RecoverKit.App/Views/MainWindow.Folder.cs`, `src/RecoverKit.Core/Folder/FolderQueue.cs`
- Test: `tests/RecoverKit.Tests/FolderQueueTests.cs`

**Interfaces:**
- Consumes: Task 3 `RepeatCheck.Apply`, `HistoryText.SkippedLine/OtherAttacksLine/AllTriedLine`.
- Produces:
  - `FolderItemState.AlreadyTried`.
  - `FolderQueue.RepeatFailed: bool` (default false; serialized).
  - `FolderQueue.Counts()` adds `AlreadyTried` to the `NotFound` count.
  - `WizardWindow.RepeatFailed: bool`.

- [ ] **Step 1: Write the failing tests**

```csharp
[Fact] public void AlreadyTriedCountsAsNotFoundAndIsNotPending()   // item.State = AlreadyTried -> Counts().NotFound == 1, Next() skips it
[Fact] public void RepeatFailedRoundTrips()                        // Save/Load keeps true
```

- [ ] **Step 2: Run them to verify they fail**

Run: `dotnet test tests/RecoverKit.Tests -c Release --filter FolderQueueTests`
Expected: FAIL.

- [ ] **Step 3: Implement the Core part**

Add the enum value, the property and the count.

- [ ] **Step 4: Wire the single-file run**

- The wizard gets a checkbox "Repeat attacks that already failed on this file", unchecked, shown only when `KeepHistory` is on.
- `StartWizard`, for a new run only (no resume), calls `RepeatCheck.Apply` after inserting the known-passwords step.
- It logs `SkippedLine` for each skipped step (`LogKind.Info`) and `OtherAttacksLine` when not empty (`LogKind.Info`, under the "Tried before" line).
- When `AllSkipped`, it logs `AllTriedLine` as a warning and does not start the run.

- [ ] **Step 5: Wire the folder run**

- FolderWindow gets the same checkbox (sets `FolderQueue.RepeatFailed`).
- In `RunFolderAsync`, after `FolderPlan.StepsFor` and only when not resuming, apply the check with the same log lines.
- `AllSkipped` sets the item to `AlreadyTried` with message "Every attack already failed on this file", logs, saves the queue, and goes to the next file without calling `RunAsync`.
- The folder list and the summary show `AlreadyTried` as "Already tried" in the not-found color.

- [ ] **Step 6: Build and run the tests**

Run: `dotnet build src/RecoverKit.App -c Release` and `dotnet test tests/RecoverKit.Tests -c Release --filter FolderQueueTests`
Expected: build succeeds with 0 errors; tests PASS.

- [ ] **Step 7: Check manually on macOS**

1. Make a ZIP with a password outside a 1-4 digit brute force.
2. Run the brute force (digits, 1-4) to the end.
3. Open the file again: the log shows the Skipped line and the run does not start.
4. Tick the checkbox: the attack runs.

- [ ] **Step 8: Commit**

`git commit -m "Skip already failed attacks in wizard and folder runs"`

---

### Task 5: Folder Skip file and time limit

**Files:**
- Modify: `src/RecoverKit.Core/Folder/FolderQueue.cs`, `src/RecoverKit.App/Views/FolderWindow.cs`, `src/RecoverKit.App/Views/MainWindow.Folder.cs`, `src/RecoverKit.App/Views/MainWindow.cs` (the cancel path that `_folderStop` uses near lines 1409 and 1691), `src/RecoverKit.Core/Settings.cs`
- Test: `tests/RecoverKit.Tests/FolderQueueTests.cs`

**Interfaces:**
- Produces:
  - `FolderItemState.Skipped`.
  - `FolderItem.Elapsed: TimeSpan` (serialized; file attack time over all folder runs).
  - `FolderQueue.TimeLimit: TimeSpan?` (null means off).
  - `FolderQueue.Skip(FolderItem item, string reason)` sets `Skipped`, `Message = reason`, and is a no-op on a finished item.
  - `static string FolderQueue.LimitText(TimeSpan limit)`: "2 h 30 min", "45 min", "3 h".
  - `Settings.FolderTimeLimitMinutes: int` (0 means off; the default for the next folder).
  - `Counts()` gains a `UserSkipped` field, separate from the existing `Skipped` (not protected or unreadable), which keeps its meaning.

- [ ] **Step 1: Write the failing tests**

```csharp
[Fact] public void SkipMarksItemAndNextMovesOn()
[Fact] public void SkipDoesNotOverwriteFound()
[Fact] public void ElapsedAndTimeLimitRoundTrip()
[Fact] public void LimitTextFormats()                    // 150 min -> "2 h 30 min"; 45 -> "45 min"; 180 -> "3 h"
[Fact] public void SkippedIsCountedSeparately()          // Counts().UserSkipped == 1, Left excludes it
```

- [ ] **Step 2: Run them to verify they fail**

Run: `dotnet test tests/RecoverKit.Tests -c Release --filter FolderQueueTests`
Expected: FAIL.

- [ ] **Step 3: Implement the Core part**

Add the enum value, the properties, `Skip`, `LimitText` and the `Counts()` field.

- [ ] **Step 4: Add the setup control**

- FolderWindow gets a row: checkbox "Give up on a file after", hours `NumericUpDown` (0-999), "h", minutes `NumericUpDown` (0-59), "min".
- Start is refused with a message when the box is ticked and both fields are 0.
- The value is stored in `FolderQueue.TimeLimit` and `Settings.FolderTimeLimitMinutes`, and prefilled from the setting.

- [ ] **Step 5: Add the run controls**

- The folder strip gets a "Skip file" button, enabled while `_folderActive`. It sets `_folderSkip = "Skipped by user"` and cancels the current run the same way Stop does (so `SessionState` is saved).
- A `DispatcherTimer` (1 s) while a file runs adds the time to `item.Elapsed`. When `TimeLimit` is reached it sets `_folderSkip = "Time limit " + LimitText(limit) + " reached"` and cancels the same way. Time spent paused by the guard counts.
- The strip shows "left on this file: 1 h 12 min" when a limit is set.
- `item.Elapsed` is saved with the queue at every file end and at Stop.

- [ ] **Step 6: Handle a skip in the folder loop**

- After `RunAsync` returns, or throws `OperationCanceledException`, with `_folderSkip` set: call `queue.Skip(item, reason)` unless the result found a password, which wins. Log the reason, clear `_folderSkip`, save the queue and continue the loop. Do not set `stopped`.
- A skip that arrives during detection or setup (before `RunAsync`) marks that item skipped the same way.
- `queue.Next()` never returns `Skipped` items, so continuing a folder does not retry them.
- History records the run as Stopped. Append the reason to the run's error text through `HistoryRecorder.Finish` by passing `SessionResult { Outcome = Stopped, Error = reason }`.

- [ ] **Step 7: Show skipped files**

The folder list shows "Skipped" plus the reason in the warning color. The summary lists "N skipped".

- [ ] **Step 8: Build and run the tests**

Run: `dotnet build src/RecoverKit.App -c Release` and `dotnet test tests/RecoverKit.Tests -c Release --filter FolderQueueTests`
Expected: build succeeds with 0 errors; tests PASS.

- [ ] **Step 9: Check manually on macOS**

Use a folder of 3 ZIPs with a custom brute force of `?a`, lengths 1-8, and a limit of 0 h 1 min.

1. File 1 is skipped after about 60 s, and the log names the limit.
2. Press Skip file on file 2: it moves to file 3 at once.
3. Stop on file 3, then reopen the folder and choose Continue: file 3 resumes and its countdown continues from the stored elapsed time.
4. Open file 1 on its own: the attack resumes from its saved state.

- [ ] **Step 10: Commit**

`git commit -m "Add skip file and per-file time limit to folder runs"`

---

### Task 6: Intel Arc sensors (Core)

**Files:**
- Create: `src/RecoverKit.Core/Hashcat/IntelTelemetry.cs` (the sources and parsing), `src/RecoverKit.Core/Hashcat/IntelNative.cs` (P/Invoke and struct layouts)
- Modify: `src/RecoverKit.Core/Hashcat/GpuTemperature.cs`
- Test: `tests/RecoverKit.Tests/IntelTelemetryTests.cs`, `tests/RecoverKit.Tests/GpuTemperatureTests.cs` (create if missing)

**Interfaces:**
- Produces:
  - `public sealed record GpuReading(string Device, int TemperatureC, double PowerWatts, int FanRpm);` Unknown values are -1, or -1.0 for power.
  - `public interface IGpuTelemetrySource : ITemperatureSource { IReadOnlyList<GpuReading> Read(); }` `ReadHottest` is the max plausible `TemperatureC`.
  - `internal interface IIntelApi { string Name { get; } bool Init(); IReadOnlyList<IntelDeviceSample> Sample(); }` with `internal sealed record IntelDeviceSample(string Name, double? TemperatureC, double? EnergyJoules, DateTime At, int? FanRpm, string? Error);` Two implementations: `IgclApi` (`ControlLib.dll`) and `LevelZeroApi` (`ze_loader.dll`).
  - `public sealed class IntelGpuSource(IIntelApi api) : IGpuTelemetrySource`. `Name` is "Intel IGCL" or "Intel Level Zero". Power comes from the energy delta between two samples divided by the elapsed seconds; it is -1 on the first sample or when the counter goes backwards.
  - `public sealed class CombinedTemperatureSource(IReadOnlyList<ITemperatureSource> sources) : IGpuTelemetrySource`. `Name` joins with " + ". `ReadHottest` is the max over the sources that answer.
  - `GpuTemperature.External` becomes the combined source of every detected source, or null when there is none. Order: Apple, nvidia-smi, then Intel: the IGCL source if it gives a plausible temperature, otherwise the Level Zero source. Never both.
  - `GpuTemperature.Readings() -> IReadOnlyList<GpuReading>` returns the latest per-device readings from all sources (nvidia-smi and Apple give temperature only).
  - `GpuTemperature.DetectionLog: IReadOnlyList<string>` holds one line per attempt ("Intel IGCL: ctlInit returned 0x...", "Intel Level Zero: 1 device, GPU sensor 54 C") for the debug log and the benchmark report.

**Native notes (from the public headers; the builder copies exact struct layouts):**

- **IGCL:** `igcl_api.h` from github.com/intel/drivers.gpu.control-library, release matching driver 32.0.101.x.
  - Call sequence: `ctlInit(ctl_init_args_t*, ctl_api_handle_t*)`, then `ctlEnumerateDevices` (count, then handles), then `ctlGetDeviceProperties` for the name and type. Keep only `CTL_DEVICE_TYPE_GRAPHICS`.
  - Read `ctlPowerTelemetryGet(handle, ctl_power_telemetry_t*)`: `gpuCurrentTemperature`, `totalCardEnergyCounter` or `gpuEnergyCounter`, and `fanSpeed[0]`. Each value is a `ctl_oc_telemetry_item_t` with `bSupported`, `units` and `value.datadouble`.
  - Set `Size` and `Version` fields as the header requires. Close with `ctlClose`.
- **Level Zero:** `zes_api.h` from github.com/oneapi-src/level-zero.
  - Call sequence: `zesInit(0)`, `zesDriverGet`, `zesDeviceGet`, then `zesDeviceGetProperties` for the name.
  - Temperature: `zesDeviceEnumTemperatureSensors` and `zesTemperatureGetProperties`, keeping `type == ZES_TEMP_SENSORS_GPU` (1), else `ZES_TEMP_SENSORS_GLOBAL` (0). Read with `zesTemperatureGetState` (double C).
  - Power: `zesDeviceEnumPowerDomains` and `zesPowerGetEnergyCounter` (energy in microjoules plus a timestamp in microseconds).
  - Fan: `zesDeviceEnumFans` and `zesFanGetState(ZES_FAN_SPEED_UNITS_RPM)`.
  - If `zesInit` is missing (old loader), set the environment variable `ZES_ENABLE_SYSMAN=1` before the first `zeInit(0)` and use the same device handles.
- Load with `NativeLibrary.TryLoad(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "ControlLib.dll"))` and the same for `ze_loader.dll`, and `NativeLibrary.TryGetExport` for every function. A missing export means `Init()` returns false.
- Every native call is wrapped. A non-zero result code is logged once through `DetectionLog`/DebugLog, and the sample has `Error` set.
- Sampling runs under a 2 s timeout on a worker thread. A timeout means no reading, and that source is disabled for the session after 3 timeouts.

- [ ] **Step 1: Write the failing tests**

All tests use a fake `IIntelApi`:

```csharp
[Fact] public void TemperatureIsReadFromSample()             // sample 54.4 -> ReadHottest 54
[Fact] public void ImplausibleValuesAreIgnored()             // -5, 0, 200, NaN -> -1
[Fact] public void PowerComesFromEnergyDelta()               // 100 J at t0, 160 J at t0+2s -> 30 W; first read -> -1
[Fact] public void EnergyCounterGoingBackwardsGivesNoPower()
[Fact] public void HottestDeviceWins()                       // iGPU 48, Arc 71 -> 71
[Fact] public void FailedInitGivesNoSource()                 // Init false -> IntelGpuSource.TryCreate returns null
[Fact] public void CombinedSourceTakesHottestOfAnswering()   // nvidia 60, intel -1, intel2 75 -> 75; Name "a + b"
[Fact] public void DetectOnThisMachineDoesNotThrow()         // GpuTemperature.External access on macOS/Windows VM -> no exception
```

- [ ] **Step 2: Run them to verify they fail**

Run: `dotnet test tests/RecoverKit.Tests -c Release --filter "IntelTelemetryTests|GpuTemperatureTests"`
Expected: FAIL.

- [ ] **Step 3: Implement**

Write `IntelGpuSource`, `CombinedTemperatureSource`, `IgclApi`, `LevelZeroApi` and the new `GpuTemperature.Detect`. The guard (`HashcatRunner.TemperatureSource`) and `RecoverySession.LogGuard` keep using `GpuTemperature.External` and now get the combined one.

- [ ] **Step 4: Run the tests to verify they pass, then the full suite on macOS**

Run: `dotnet test tests/RecoverKit.Tests -c Release --filter "IntelTelemetryTests|GpuTemperatureTests"`, then `dotnet test tests/RecoverKit.Tests -c Release`
Expected: PASS.

- [ ] **Step 5: Commit**

`git commit -m "Read Intel Arc temperature, power and fan"`

---

### Task 7: Intel sensors in the app and reports

**Files:**
- Modify: `src/RecoverKit.App/Views/MainWindow.cs` (`HottestGpu` use near line 1429 and the pill text near line 333), `src/RecoverKit.App/Views/MainWindow.Live.cs`, `src/RecoverKit.App/Views/PreferencesWindow.cs` (near line 397), `src/RecoverKit.Core/Diagnostics/BenchmarkSetup.cs`, `src/RecoverKit.Cli/Program.cs` (only if it prints sensor info)
- Test: `tests/RecoverKit.Tests/BenchmarkReportingTests.cs`

**Interfaces:**
- Consumes: Task 6 `GpuTemperature.External`, `Readings()`, `DetectionLog`.
- Produces: `BenchmarkSetup.SensorsLine(IReadOnlyList<GpuReading> readings, string? sourceName) -> string`, for example "GPU sensors: Intel IGCL: Intel(R) Arc(TM) A380 Graphics 54 C, 38 W, fan 1200 RPM", or "GPU sensors: none readable".

- [ ] **Step 1: Write the failing test**

```csharp
[Fact] public void SensorsLineListsReadings()     // one reading 54/38.2/1200 -> exact text above (power rounded to whole W)
[Fact] public void SensorsLineWithoutReadings()   // [] -> "GPU sensors: none readable"
[Fact] public void SensorsLineOmitsUnknownParts() // power -1, fan -1 -> "... 54 C"
```

- [ ] **Step 2: Run it to verify it fails**

Run: `dotnet test tests/RecoverKit.Tests -c Release --filter BenchmarkReportingTests`
Expected: FAIL.

- [ ] **Step 3: Implement `SensorsLine` and add it to the benchmark report**

Add the line to the setup section, after the "GPU temperature guard" line, and write `DetectionLog` to the debug log at the start of every benchmark.

- [ ] **Step 4: Feed the live view from the sensors**

- While a run is active and `GpuTemperature.External` is not null, a background poll every 5 s (`Task.Run`, never on the UI thread) stores the latest `Readings()`.
- When hashcat reports no GPU temperature, `_gpuTemp` uses the hottest polled value.
- The pill shows "GPU 54 °C · 38 W" (the existing separator) and adds the power only when it is known. The fan is shown in the live view's thermal text when known.
- Preferences keeps its line and shows the source name from the combined source.

- [ ] **Step 5: Build and run the tests**

Run: `dotnet build src/RecoverKit.App -c Release` and `dotnet test tests/RecoverKit.Tests -c Release --filter BenchmarkReportingTests`
Expected: build succeeds with 0 errors; tests PASS.

- [ ] **Step 6: Commit**

`git commit -m "Show Intel sensor readings in live view and reports"`

---

### Task 8: Guarded benchmark for modes without a built-in hash

**Files:**
- Modify: `src/RecoverKit.Core/Diagnostics/MatchedSpeedProbe.cs`, `src/RecoverKit.App/Ui/SpeedProbe.cs` (the "not measured: configured GPU guard..." branch near line 112)
- Test: `tests/RecoverKit.Tests/MatchedSpeedProbeTests.cs`

**Interfaces:**
- Produces:
  - `internal static RunRequest? MatchedSpeedProbe.CreateExampleRequest(int mode, HashModeInfo info, Settings settings, IReadOnlyList<BackendDevice> devices, string directory, TimeSpan duration, bool optimized)`. It returns null when `info.ExampleHash` is empty or `info.BenchmarkMask` is null. The request has a `-a 3` mask from `info.BenchmarkCharset1`/`info.BenchmarkMask` (as `-1 <charset> <mask>`, as in `HashModeInfo.BenchmarkLength`), plus `--runtime`, `--restore-disable`, `--logfile-disable`, `--keep-guessing`, `--potfile-disable` (via `DontUsePasswordCache`), and `Guard = HashcatRunner.GuardFor(copy, devices)`.
  - `public static Task<double> MatchedSpeedProbe.MeasureExampleAsync(HashcatTool tool, Settings settings, IReadOnlyList<BackendDevice> devices, int mode, TimeSpan duration, CancellationToken ct)` returns the GPU speed, or 0 when not measurable. It runs `PowerLimitAllowsAsync` first, writes `info.ExampleHash` to `synthetic.hash`, registers the hash with DebugLog, and reuses the existing status-based `MeasureAsync(mode, duration, runGpu, null, ct)`.

- [ ] **Step 1: Write the failing tests**

```csharp
[Fact] public void ExampleRequestUsesExampleHashMaskAndGuard()   // info with ExampleHash "x", BenchmarkMask "?b?b?b?b?b?b?b", charset null;
                                                                 // settings GpuTempLimit on -> request.Guard is { Active: true }, Args contain "-a","3", "--runtime"
[Fact] public void ExampleRequestNeedsExampleHashAndMask()       // ExampleHash null -> null; BenchmarkMask null -> null
[Fact] public void ExampleRequestKeepsDuty()                     // duty 50 -> Guard.DutyPercent == 50
```

Use the setting names `Settings` really has for the temperature limit and duty; look them up in `HashcatRunner.GuardFor`.

- [ ] **Step 2: Run them to verify they fail**

Run: `dotnet test tests/RecoverKit.Tests -c Release --filter MatchedSpeedProbeTests`
Expected: FAIL.

- [ ] **Step 3: Implement both methods**

- [ ] **Step 4: Use the guarded probe in `SpeedProbe.MeasureAsync`**

- In the branch that currently returns "not measured: configured GPU guard, duty or power limit prevents a standalone benchmark", call `MeasureExampleAsync`. The engine line reads "hashcat, guarded timed attack on hashcat's example hash" with the invocation arguments as for other rows.
- If it returns 0, keep "not measured" with the real reason: "no example hash for this mode" or "power limit not applied".
- Leave the unguarded `-b` path unchanged when no guard, duty or power limit is configured.

- [ ] **Step 4b: Report throttling in every guarded benchmark row**

Both guarded probes (the existing matched probe and the new example-hash probe) run hashcat through `HashcatRunner` with a `Guard`. Subscribe to `HashcatRunner.Thermal` (and the hybrid runner's guard events where the hybrid path is used) during the measurement and collect:

- the number of guard pauses;
- the total paused seconds;
- the hottest temperature seen;
- whether the duty cycle was below 100%.

Produce `public sealed record ThrottleInfo(int Pauses, TimeSpan Paused, int HottestC, int DutyPercent) { public bool Throttled => Pauses > 0 || DutyPercent < 100; }` from a pure helper `internal static ThrottleInfo MatchedSpeedProbe.Summarize(IReadOnlyList<(DateTime At, ThermalEvent Event)> events, DateTime end, int dutyPercent)`. A pause still open at `end` counts until `end`.

Add `Throttle` to the benchmark row details (`SpeedProbe.Details`). The report row shows a line when throttled: "Throttled by the GPU temperature limit: paused 2 times, 14 s in total, hottest 86 C; the rate is lower than the GPU can reach" and/or "GPU duty cycle 50%: the rate is limited by it".

Tests in `MatchedSpeedProbeTests`:

```csharp
[Fact] public void SummarizeCountsPausesAndTime()      // Paused at 0s, Normal at 10s, Paused at 20s, end 24s -> Pauses 2, Paused 14s
[Fact] public void SummarizeNoEventsIsNotThrottled()   // [] duty 100 -> Throttled false
[Fact] public void SummarizeDutyBelow100IsThrottled()  // [] duty 50 -> Throttled true
[Fact] public void SummarizeHottestFromEvents()        // temps 80, 86, -1 -> 86
```

- [ ] **Step 5: Build, run the tests, and check manually on macOS**

Run: `dotnet build src/RecoverKit.App -c Release` and `dotnet test tests/RecoverKit.Tests -c Release --filter MatchedSpeedProbeTests`
Expected: build succeeds with 0 errors; tests PASS.

Manual check on macOS:
1. Turn the temperature guard on and run the full benchmark.
2. The 7-Zip and KeePass rows show a rate and the guarded engine line, with no "not measured" rows except where a reason is given.
3. Compare one mode with the guard off (`-b`) and on: the rates are within a factor of 2. Note the numbers in the commit's task report, not in the commit message.

- [ ] **Step 6: Commit**

`git commit -m "Measure guarded formats with a timed example hash attack"`

---

### Task 9: Docs and changelog

**Files:**
- Modify: `README.md`, `CHANGELOG.md`

- [ ] **Step 1: Update `README.md`**

Document the folder Skip file button and time limit, the repeat check with its checkbox and the "Tried before with other attacks" notice, and the Intel Arc sensor support (Windows, Arc driver). Plain hyphens only.

- [ ] **Step 2: Update `CHANGELOG.md`**

Add an `## [Unreleased]` section with Added (skip and time limit, repeat check, Intel Arc sensors) and Fixed (benchmark rows "not measured" with the temperature guard on).

- [ ] **Step 3: Check for dashes**

Run: `grep -nP "[\x{2012}-\x{2015}]" README.md CHANGELOG.md`
Expected: no output.

- [ ] **Step 4: Commit**

`git commit -m "Document skip, repeat check and Intel sensors"`
