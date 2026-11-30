# Folder mode, attack history and known passwords

Date: 2026-11-30. Source: feedback from a Windows user (Milan) on RecoverKit 1.9.1.

## Intent

Milan asked for three things:

1. During some dictionary attacks the "Trying" field shows "stdin" instead of the dictionary name.
2. A history per file: what was tried, how, and how it ended.
3. Folder mode: pick a folder, choose the attacks once, and let RecoverKit work through every
   protected file in it, moving to the next file after a find or after the attacks run out.

Added in the conversation: passwords RecoverKit has already found (tens to hundreds) are tried
first on every file, in folder mode and for single files. Reused passwords are common and this
check takes seconds, so it is a cheap early win.

## Goals

- "Trying" always names what is being tried.
- Every attack run on a file leaves a record in a SQLite history the user can browse later, unless
  history is turned off in Preferences.
- A folder of protected files can be processed unattended with one attack setup.
- Every run (single file or folder) starts with a quick check of all previously found passwords.

## Non-goals

- No per-file wizard in folder mode (approach C was rejected).
- No parallel processing of several files at once: one file at a time, using all devices.
- No new attack types.
- History is a record of runs, not a password manager; the potfile password cache keeps working as today.

## Anti-goals

- Folder mode must never skip a password the chosen attacks would have found on a single-file run
  (project rule: correctness before speed).
- No dialogs that block an unattended folder run (KeePass keyfile question, "continue interrupted
  attack?" prompt, password-found window): folder mode must keep going without a click.
- No full passwords written into the debug log (existing rule; DebugLog masks hashes).

## Constraints

- .NET 10, Avalonia UI (`src/RecoverKit.App`), core logic in `src/RecoverKit.Core`, xUnit tests in
  `tests/RecoverKit.Tests`. Tests must pass on macOS and Windows before a push.
- Plain hyphens only in UI text and docs; no Unicode dashes.
- Attacks are `AttackSpec` lists run by `RecoverySession.RunAsync` (hashcat path), with separate
  CPU paths for RAR3 (`RecoverySession.Rar3.cs`) and 7-Zip (`RecoverySession.SevenZip.cs`).
- Found passwords live in the potfile (`Settings.PotfilePath`, lines `hash:plain`, plains may be
  `$HEX[...]`) and, for volumes with keyfiles, per-target potfiles in `VolumePasswordCacheDir`.
- Files are identified by `SessionState.KeyFor(target)` (hash of modes and hash lines), which
  survives renames and moves.

## Part 1: "Trying stdin"

Cause: when RecoverKit feeds candidates through stdin (length-filtered or combined dictionaries,
compressed lists, streamed rule passes, CPU brute force), hashcat's status reports its guess base
as stdin, and `MainWindow.TryingText` (`MainWindow.cs:1376`) shows it as is. The same text feeds the
live ticker (`MainWindow.Live.cs:226`).

Fix: `RecoverySession.StepStarted` already passes the step description. Keep it per step; when the
status guess base is empty or is hashcat's stdin/pipe name, show the step's own label instead
(dictionary file name plus rules, or the mask/charset for generators). Keep `TryingText` a pure,
tested function that takes the status and the fallback label.

## Part 2: Attack history (SQLite)

Decided with the user: history lives in a SQLite database, can be turned off in Preferences (on by
default), and has its own window for browsing it.

### Storage

`AppDataDir/history.db` via `Microsoft.Data.Sqlite` (adds the bundled native SQLite library to the
Windows installer and the macOS app bundle; the builder checks both packaging paths). Written from
Core so the CLI can record too. Schema details are the builder's, covering at least:

- **run**: file name, full path at the time, file identity (`SessionState.KeyFor(target)`, so a
  renamed or moved file matches its earlier runs), format name, start and end (UTC), duration,
  outcome (`SessionOutcome`), error text, whether it ran in folder mode, the found password (plain
  text, like the password cache) and the recovered key for ZipCrypto key recovery.
- **settings used** for the run: device strategy and devices, workload, kernel choice (optimized or
  pure), hybrid CPU+GPU, power limit, priority. Stored as one JSON column is fine.
- **step**: per run, in order: the step description (`Describe()` / prepared description, which names
  the dictionary, rules, mask or charset and lengths), candidates tested, keyspace, average speed,
  duration, result (found, exhausted, stopped, error, skipped with reason).

"Passwords tried" means the attacks as above with their candidate counts, not each candidate
(that would be millions to billions of rows per run).

Writing: a run row is created when the run starts and updated at every step boundary and at the end,
so a crash or power loss keeps everything up to the last step. A database error is logged and never
stops an attack.

### Setting

Preferences: "Keep attack history" (default on). Off stops new records; existing records stay until
deleted. Next to it: "Delete history..." (with confirmation) empties the database. The password cache
and the known-passwords step do not depend on this setting.

### History window

Opened from the menu ("History...") and from a "Tried before: N runs, last <date>, <result>. Show
history" line in the log when an opened file has history (the window then filters to that file).

```
 History                                         [search: file name or path   ]
 +------------+------------------+--------+-----------+----------+-----------+
 | Date       | File             | Format | Result    | Duration | Avg speed |
 | 2026-11-29 | invoice.pdf      | PDF 1.7| Kaja1987  | 0:02:14  | 1.2 M/s   |   (green)
 | 2026-11-28 | backup.zip       | ZIP AES| Not found | 3:10:05  | 85 k/s    |   (red)
 +------------+------------------+--------+-----------+----------+-----------+
 Details: D:\Archives\invoice.pdf
   Settings: GPU only, workload 3, optimized kernels
   1. Passwords found earlier (42)      42 tested       not found
   2. Dictionary rockyou.txt            14.3 M tested   found
   Password: Kaja1987  [Copy]
```

- Result column: the password itself when found (decided with the user; not masked), in green
  (`Palette.SuccessBrush`). Not found in red (`Palette.ErrorBrush`). Stopped and error in the
  warning and dim colors, with the error text in the details. Unlocked by key: green, "Key recovered".
  Theme brushes are used so both light and dark themes stay readable.
- An empty password shows as "(empty)".
- Search by file name or path, sort by column, newest first by default.
- Details pane: full path, settings, steps; actions: Copy password, Show in folder, Open the file in
  RecoverKit (when it still exists and no attack runs), Delete this run.

## Part 3: Known passwords first

Before the first attack step of any new run (not a resumed one), RecoverKit runs a dictionary step
built from every plaintext in the password cache(s), deduplicated, `$HEX[...]` decoded to raw bytes
the same way the existing cache code does. It runs through the normal engine for that format
(hashcat, RAR3 CPU, 7-Zip CPU), so it works for every format.

- Skipped when the cache is empty, or when "Don't use password cache" is set in Preferences
  (that setting already exists and means the user does not want cached passwords used).
- It appears in the log, live view and history as its own step: "Passwords found earlier (N)".
- It is not saved into the resumable step list; a resumed run does not repeat it.
- The existing exact-hash cache lookup (`FoundInCache`) stays and still runs first.

## Part 4: Folder mode

Approach A (chosen): one attack list for the whole folder, picked from the scenarios, with format-
specific steps skipped per file.

### Approaches considered

- **A. Pick a scenario for the folder** (chosen): offer the named scenarios plus "Automatic (each
  file's default scenario)" and a custom list limited to steps that work on any format (dictionary,
  dictionary with rules, mask, brute force). Predictable, one setup. No per-file tuning.
- **B. Run the full wizard on the first file and reuse its steps:** full options, but steps tuned
  for one format become wrong or invalid for another, and it is hard to explain what carried over.
- **C. A wizard for each file up front:** most control, but 30 files means 30 wizards before
  anything starts, which defeats folder mode.

### Flow

1. File > Open folder... (and dropping a folder on the window).
2. RecoverKit scans the folder including subfolders, runs `FormatDetector.Detect` on each file in
   the background, and shows a folder setup window:
   - list of files with format and state: will attack, already found (in cache), not protected,
     unsupported or unreadable (with reason);
   - attack choice: "Automatic (each file's default scenario)" (default), any named scenario, or a
     custom list built from generic steps;
   - Start.
3. Run: files in list order. For each file: exact cache lookup, known passwords step, then the
   chosen steps. Steps the format cannot run (key search on non-ZipCrypto, Stay on non-ZIP, steps
   the planner rejects) are skipped with a log line and a "skipped" history entry.
4. After a find, the found password joins the known passwords list for the remaining files
   (the potfile is updated by the run already; the list is rebuilt per file).
5. A found password does not open the "password found" window; it is shown in the folder list and
   log, and copied nowhere automatically. Auto-decrypt and the "execute on success/fail" settings
   apply per file as in single-file mode.
6. Stop stops the current file and the queue. The queue (folder, file list, attack choice, position)
   is saved; opening the same folder again offers to continue. The current file resumes through the
   existing `SessionState` mechanism.
7. At the end: a summary in the log: N found, M not found, K skipped, with each file and result.

### UI while running

The existing main window live view shows the current file as today. Above it, a compact folder
strip: "File 4 of 23: invoice.pdf" with found / not found / remaining counts and a link to show the
folder list. The builder decides the exact layout; a text sketch:

```
 Folder: D:\Archives   File 4 of 23: invoice.pdf    found 2  not found 1  left 19   [Show list]
 +----------------------------------------------------------------------------------+
 |  (existing live view for the current file)                                        |
```

### Outcomes per file (decided during review; marked as the designer's calls)

- **Found:** password shown in the folder list and log, added to known passwords for later files.
- **Not found:** all steps exhausted.
- **Unlocked without password** (ZipCrypto `KeyRecovered` from the Stay key search): counts as done,
  the decrypted copy is listed; the remaining password steps are not run. The user's goal is access
  to the contents, which the decrypted copy gives. (Designer's call.)
- **Error on this file** (read failure, planner error, corrupt file): logged, marked "error" with the
  message, the queue moves on. A continued queue does not retry it automatically. (Designer's call.)
- **Error that would hit every file** (no usable device, no OpenCL/CUDA platform, hashcat missing or
  failing to start, `HashcatRunner.NoCpuDeviceMessage`): the queue pauses at that file, keeps it
  pending, and shows the same Dependencies page as single-file mode. It never marks the remaining
  files as failed. (Designer's call.)

### Per-file prompts in folder mode

- GPU power limit: the power-limit confirmation (and its admin prompt) is asked once when the folder
  run starts, and the one power-limit session is kept for the whole queue rather than per file.
  This moves the power-limit setup out of `RecoverySession.RunAsync` for queue runs. (Designer's call.)
- Password cache off ("Don't use password cache"): the known-passwords step cannot run and found
  passwords are not saved by the engine. Found passwords are still recorded in the history when
  history is on. When both are off, folder mode shows a warning at Start that found passwords are
  kept only in the folder results while RecoverKit is open. Either way, with the cache off they are
  not reused for other files. The user can go on or cancel. Settings are not overridden.
  (Designer's call.)
- Reopening a finished or stopped folder shows each file's result; a found file shows its password
  taken from the history database when history is on, otherwise from the password cache.
- KeePass: no keyfile question; attacked as password-only.
- Interrupted single-file session found for a file: continue it automatically only if its steps are
  the same as the folder's; otherwise start the folder's steps (the old session file is kept until
  the new run finishes or saves its own).
- Files whose password is already in the cache count as found without running anything.

## Left to the builder

- Exact window layouts, wording, and the history database schema.
- Whether the history writer hooks into `RecoverySession` events or wraps it.
- How the folder queue state is stored (one JSON file in AppDataDir is fine).
- Ordering of files (path order is fine).
- File size limit or extension filter for the scan, if detection of large unrelated files is slow.

## Testing

- Unit: `TryingText` with stdin/pipe bases; history database writing, reading, disabled setting,
  delete; known-passwords list
  building (dedup, `$HEX[]`, empty cache, disabled cache); folder scan classification; step
  filtering per format; queue state save and resume.
- Integration: a folder with a few small test files (ZIP, PDF, Office) whose passwords are short,
  run end to end in the CLI or test harness; at least one file whose password equals another file's
  password must be found by the known-passwords step.
- Manual on Windows (winbench VM) and macOS: folder run, stop and continue, history window.
