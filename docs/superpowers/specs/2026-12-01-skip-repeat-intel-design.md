# Skip and time limit, no repeated attacks, Intel Arc sensors, guarded benchmark

Date: 2026-12-01. Source: feedback from Milan (Windows, Intel Arc A380) on RecoverKit 1.10.0, plus
his benchmark report (`Benchmark_2026-11-30 intel A380.html`).

## Intent

Milan's words, translated: "The folders are great; maybe add an option to skip when it takes too long.
If it is not there already, it could warn you that the same attack already ended negatively in the
past. Could the Intel support be improved with temperatures etc.? Attached a benchmark for the A380."

Why, as discussed with the user:

- Folder mode should not get stuck on one hard file for days while easy files wait.
- Repeating an attack that already ran to the end on the same file cannot find anything new; it only
  wastes hours. By default it is skipped.
- On Intel Arc the GPU temperature guard is blind: hashcat cannot read Intel sensors on Windows and
  RecoverKit's only extra sources are nvidia-smi and Apple chip sensors.
- The benchmark report shows 14 of 34 rows "not measured: configured GPU guard, duty or power limit
  prevents a standalone benchmark" (7-Zip, KeePass, Android backup, PDF R5, OpenDocument, wallets,
  TrueCrypt RIPEMD-160). This hits every GPU with the guard on, not only Intel.

## Goals

1. Folder mode: a "Skip file" button and an optional time limit per file, in hours and/or minutes.
2. Steps that already ran to the end on the same file with the same attack definition are skipped
   by default, with a log line; a file whose every step was already exhausted is skipped as
   "Already tried". A checkbox runs them anyway. When earlier failures used different attacks, a
   notice line tells the user what was tried before.
3. Intel Arc GPU temperature (plus power and fan when readable) on Windows, feeding the temperature
   guard, the live view and Preferences.
4. Every format in the benchmark gets measured with the guard, duty and power limit in force.

## Non-goals

- No time limit or Skip in single-file mode (Stop already does that there).
- No Linux Intel support (no Linux release exists).
- No Intel power limit or fan control; reading only.
- No change to how hashcat itself picks devices on Intel.

## Anti-goals

- Never skip a step that could find the password (project rule: correctness before speed). A false
  "same attack" match is the one failure that matters for part 2; when in doubt, run the step.
- A skipped or timed-out file must not lose its progress: attacking it later continues where it stopped.
- Intel sensor code must never crash or hang the app when the driver, DLL or function is missing, or
  on non-Intel machines. A failed source is simply absent.
- The benchmark must never run a GPU past the user's configured limits.

## Constraints

- .NET 10, Avalonia (`src/RecoverKit.App`), core in `src/RecoverKit.Core`, xUnit tests in
  `tests/RecoverKit.Tests` (Core only). Full test suite on macOS and Windows (winbench VM) before push.
- Plain hyphens only; no Unicode dashes in UI text or docs.
- The Windows test VM has no GPU, so Intel code is verified by unit tests with fake native calls and
  by Milan on real hardware. His A380 sits in a QEMU guest with passthrough; the driver APIs work there.
- History is SQLite (`HistoryStore`, `user_version` 1); a schema change needs a migration to 2 that
  keeps existing rows.

## Part 1: Skip file and time limit (folder mode)

- Folder strip (MainWindow.Folder.cs), next to Stop: "Skip file". It stops the current file only; the
  queue moves to the next file.
- Folder setup window (FolderWindow): "Give up on a file after [h] hours [m] minutes", off by default
  (a checkbox enables the two numeric fields; either may be 0 but not both). Stored in `FolderQueue`
  (e.g. `TimeLimit` as a TimeSpan?) so a continued folder keeps it, and remembered in Settings as the
  default for the next folder.
- The limit counts the file's attack time in folder mode, wall-clock (time spent cooling or paused by
  the guard counts too). It carries over when a folder run is stopped and continued later: elapsed time
  per file is stored in `FolderItem` and saved with the queue, so stopping every evening still reaches a
  10 h limit. (Designer's call.) The strip shows the remaining time for the file.
- Skip and time limit both stop the session the normal way, so `SessionState` keeps its progress.
- New `FolderItemState.Skipped` with a message ("Skipped by user" / "Time limit 2 h 30 min reached").
  History records the run as Stopped with that reason (outcome Stopped, error/notes text). Counts and
  the end summary list skipped files separately.
- Continuing a saved folder does not retry skipped files automatically (same as errors). Opening the
  file on its own, or a new folder run, continues from its saved session (existing resume logic).
- The existing folder-level "Skipped" count (not protected/unreadable) stays separate in wording:
  "skipped" for user/time-limit skips, "not attacked" for the others. Builder picks final wording.

## Part 2: No repeated attacks

### Fingerprint (approach B, chosen)

Each attack step gets a fingerprint stored in history: SHA-256 over a canonical form of everything that
decides which candidates are tested:

- the `AttackSpec` fields that define candidates (kind, charset flags, user charset, alphabet, lengths,
  mask, custom charsets, hashcat mask, increment, rules preset, length filters). `Label` and
  `DictionaryKernel` are excluded (display and kernel choice do not change candidates);
- for every dictionary and rules file: full path is NOT used; size and SHA-256 of the contents are.
  The content hash is cached (path, size, last write time -> hash) in the history database, so a large
  dictionary is hashed once;
- the known-passwords step: the hash of its list file content (the file is already content-named).

- a code constant `CandidateEngineVersion` (starts at 1). It is bumped whenever a fix changes which
  candidates any engine or code-generated rule set (two-word, three-word presets in `Generators`)
  actually tests, for example a fix for an engine that skipped candidates. A bump makes every earlier
  "already failed" record stop matching, so steps run by a later-fixed engine are run again. Including
  the app version instead was rejected: every update would reset the history. (Designer's call, from
  the review: engines in this project have skipped candidates before.)

Settings that do not change the candidates (devices, workload, kernels, hybrid, priority, power limit,
guard) are not in the fingerprint. The target identity is `SessionState.KeyFor(target)` as today.

A step counts as "already failed" only when a history row for the same file key has the same
fingerprint and a new flag `confirmed_exhausted` set. That flag is recorded at the moment the step
ends, only when the engine itself reported the step finished with no password (hashcat status
Exhausted / exit code 1, the native, hybrid, RAR3, 7-Zip and ZIP dictionary runners' own "done"
results). Today's `CloseRunning(StepResult.Exhausted)` on the next step starting is not proof and does
not set it. Counts (tested vs keyspace) are not used: keyspace is RecoverKit's estimate and tested
excludes resumed work. A step finished across several resumed runs counts: resume continues the same
step from its saved position, so an engine-confirmed end of the final piece covers the whole step.
Stopped, error and skipped steps never count. (Designer's call, from the review.) Steps the
planner splits (Pass 2, RuleExpanded) roll up to the user-level step: the user step counts only when
all its prepared parts were exhausted. Runs from 1.10.0 have no fingerprint and never match.

### Behavior

- Before a run (single file and folder), each chosen step whose fingerprint already failed on this file
  is skipped with a log line: "Skipped: Dictionary rockyou.txt + best64, already ran to the end on this
  file on 28.11.2026 without finding the password." It is recorded as a Skipped history step.
- If every step is skipped, the file is not attacked. Single file: a log line and no run. Folder mode:
  `FolderItemState.AlreadyTried`, counted with not found in the summary.
- Default on. A checkbox "Repeat attacks that already failed on this file" in the wizard (single file)
  and in the folder setup turns it off for that run. Not a global preference. (Designer's call: keeps
  the default safe from being turned off and forgotten.)
- The known-passwords step is skipped by the same rule when its list is unchanged.
- Notice for different attacks (user's request): when the file has earlier failed runs (not found or
  exhausted steps) whose fingerprints do not match the current steps, the log shows a notice listing
  them, e.g. "Tried before with other attacks, not found: Dictionary rockyou.txt (28.11.2026),
  Brute force a-z0-9 1-6 (29.11.2026)." It replaces or extends today's "Tried before" line; the Show
  history link stays. In folder mode it goes to the log for that file.

## Part 3: Intel Arc sensors (approach C, chosen)

New `ITemperatureSource` implementations, tried on Windows after the existing ones in
`GpuTemperature.Detect` (order: Apple, nvidia-smi, Intel IGCL, Intel Level Zero):

1. **IGCL** (Intel Graphics Control Library, `ControlLib.dll` in System32, installed by the Arc
   driver): `ctlInit`, `ctlEnumerateDevices`, `ctlPowerTelemetryGet` -> GPU temperature, fan speed,
   card power (from energy counter deltas).
2. **Level Zero Sysman** (`ze_loader.dll`): `zesInit`, `zesDriverGet`, `zesDeviceGet`,
   `zesDeviceEnumTemperatureSensors` + `zesTemperatureGetState` (GPU sensors), and when available
   `zesDeviceEnumPowerDomains`/`zesPowerGetEnergyCounter`, `zesDeviceEnumFans`/`zesFanGetState`.

- `GpuTemperature.External` becomes a combined source: every source that reads plausibly (0-150 C)
  is kept, and the guard uses the hottest GPU across all of them and all their adapters (NVIDIA plus
  Arc, Intel integrated plus Arc). The guard should err on the cool side, so the hottest wins even if
  it is a GPU hashcat does not use. The name lists the sources ("nvidia-smi + Intel IGCL"). IGCL and
  Level Zero report the same Intel devices, so on Intel the first of the two that works is used, not
  both. (Designer's call, from the review.) Each attempt and its result
  (function, return code) goes to the debug log so Milan's report tells us which worked.
- Load only from the system directory (no DLL search path hijack), the same trust rule as nvidia-smi.
- Extend the interface (or add an optional one) for power watts and fan RPM/percent; -1 when unknown.
- Uses: the guard (already uses `GpuTemperature.External`), the live view temperature (today fed from
  hashcat status; fall back to the external source when hashcat reports none), Preferences temperature
  line (already shows the source name), and the benchmark report setup section: a "GPU sensors" line
  ("Intel IGCL: 54 C, 38 W, fan 1200 RPM" or "none readable").
- Power and fan appear next to the temperature in the live view when readable (builder picks layout).
- If both Intel paths fail on Milan's card, we learn why from the debug log and iterate.

## Part 4: Guarded benchmark for the "not measured" formats

Today `SpeedProbe.MeasureAsync` falls back to hashcat's `-b` benchmark for modes without a built-in
benchmark hash, and refuses when the guard, duty or power limit is on, because `-b` cannot be paused.

Change: for those modes run the same guarded timed attack as `MatchedSpeedProbe` (HashcatRunner with
`RunRequest.Guard`, `--runtime`, `--keep-guessing`, `--potfile-disable`), using hashcat's example hash
for the mode (`HashModeInfo.ExampleHash` from `ModeInfoAsync`) and a brute-force mask at hashcat's
benchmark length for that mode. Power limit: same `PowerLimitAllowsAsync` check as today's matched
probe. Speed is taken from the status lines as in `MatchedSpeedProbe`.

- Modes with special hash line requirements (none known) fall back to "not measured" with the real
  reason, never to an unguarded `-b`.
- The unguarded `-b` path stays only when no guard, duty or power limit is configured (unchanged), or
  the builder may switch everything to the guarded path if results match `-b` closely; that is the
  builder's call after comparing a few modes.
- The report states the engine and arguments as for other rows.
- Every guarded benchmark row (this probe and the existing matched probe) says when the GPU guard
  throttled the measurement: number of pauses, total paused time, hottest temperature, and a duty cycle
  below 100%, so a low rate is not mistaken for the card's real speed (user's request, 2026-12-01).

## Approaches considered

- Part 2 matching: A, match on stored step description and candidate count (works on 1.10.0 history,
  but two different dictionaries with the same name and line count would match and a password could be
  missed); B, exact fingerprint with file content hashes (chosen; 1.10.0 runs do not match).
- Part 3: IGCL only, Level Zero only, or both (chosen: we cannot test locally, both doubles the chance
  the first test build works and the log tells which one did).
- Part 4: guarded timed attack on the example hash (chosen); running `-b` anyway with only hashcat's
  `--hwmon-temp-abort 95` (rejected: bypasses the user's guard, duty and power limit).

## Left to the builder

- Exact layouts and wording; whether Skip/time limit is a new `FolderItemState` or a reason on Stopped.
- Fingerprint canonical form and schema details (new `fingerprint` column on step; hash cache table).
- Native interop details for IGCL and Level Zero (struct layouts from the public headers).
- Whether the guarded benchmark replaces `-b` entirely.

## Testing

- Unit: time limit stops the file and marks it skipped; skip keeps session state; fingerprint is stable
  across Label/kernel changes and differs on any candidate-defining change or dictionary content
  change; exhausted vs partial vs stopped matching; planner split roll-up; all-steps-skipped file;
  notice line text; schema migration 1 -> 2 keeps rows; IGCL/Level Zero parsing with fake native
  calls (missing DLL, missing export, error codes, implausible values); guarded benchmark request built
  from an example hash.
- macOS e2e: folder run with a time limit of 1 minute on a file with a long brute force; Skip file;
  second folder run skips the exhausted steps and lists the file as Already tried.
- Windows VM: full tests; benchmark rows for 7-Zip/KeePass with the guard on run on CPU-only hashcat if
  available, otherwise unit coverage. Intel sensors: test build for Milan with debug log.
