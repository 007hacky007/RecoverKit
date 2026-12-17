# Changelog

All notable changes to RecoverKit. Downloads are on the
[releases page](https://github.com/007hacky007/RecoverKit/releases).

## [1.12.1] - 2026-12-17

### Changed
- The live view no longer shows a sample from anywhere in the step ("e.g. ..."). "Testing: ..." is a
  candidate the attack tested at about its current position: the built-in CPU engine reports its
  own, and for hashcat it is worked out from the restore point and progress, so it can be a moment
  behind or ahead of the attack. It is hidden where hashcat's position cannot be turned into a
  candidate (a mask attack on the GPU alone, which uses hashcat's own Markov order, and candidates
  fed through stdin).

### Fixed
- Folder mode: a batch no longer fails with hashcat's "This hash-mode plugin cannot crack multiple
  hashes with the same salt" (RAR 3 `-m 23800`, also RAR 5 and WinZip AES). Files that share a salt
  go into separate passes, and identical hashes are attacked once.
- Folder mode: "Skip file" during a batch skips only the current file; the other files go on. A
  batch that cannot run together falls back to attacking the current file on its own, without an
  error entry in the history for every file of the batch.
- Folder mode: every file of a batch gets its own history entry, so the repeat check works per file.
  A password found for some files of a batch is kept even when hashcat ends the batch as exhausted.
  Batches are not formed with a per-file time limit or for files with steps that already failed.
- WinZip AES entries up to 4 MiB go to hashcat with their full data. Larger entries are checked by
  the built-in CPU engine only: in 1.12.0 the part of an attack that hashcat ran on an entry over
  4 KiB could never match. Continuing a folder run saved by 1.12.0 attacks such files again when they
  ended as not found or already tried, as it does for any file that changed since it was tried.
- Candidate preview: samples spread over the whole keyspace (increment masks, the end of a wordlist,
  rules at the end of a rule file) without repeats; UTF-16 wordlists are left to hashcat.
- Folder scan results cached by an older version are scanned again, and on macOS and Linux file
  names that differ only in case are kept apart.
- hashcat no longer reads key presses from the console RecoverKit runs in. On Windows hashcat could
  stay open after an attack had finished when started from a console (the CLI, or a script), and a
  key pressed in a terminal running the CLI could pause or quit hashcat.

## [1.12.0] - 2026-12-16

### Added
- Candidate preview in the attack wizard and live view: see a sampled candidate rotating live during
  an attack, or click "Preview..." to inspect the first 1,000 combinations or a sample spread across
  the full keyspace (works for brute-force, masks, and dictionaries with or without rules).
- "Open Folder" button directly in the top toolbar next to "Open".
- Copy button and selectable text for recovered passwords in the Folder Results window.
- Folder mode: automatically batches compatible same-mode archive hashes into a single multi-hash
  attack pass (up to 64 files per batch) when password caching is enabled.
- Caching for folder scan results and wordlist directory listings across restarts, re-using
  unchanged files verified by size and modification time.

### Fixed
- WinZip AES (`$zip2$`, mode 13600) extraction on large entries no longer triggers hashcat's
  `Separator unmatched ... expected '*'` error; oversized entries pass an empty body to hashcat and
  are verified against the full HMAC on the CPU.
- Clicking the "Show history" inline link when opening a previously tried file now opens the history
  dialog instead of being swallowed by the surrounding selectable text block.
- Folder scanning deduplicates multi-part/split archives (`.7z.001`/`.002`, `.zip.001`/`.002`,
  `.z01`/`.zip`, `.part1.rar`/`.part2.rar`, `.r00`/`.rar`) so secondary parts are not queued and
  attacked separately.

## [1.11.0] - 2026-12-01

**Intel Arc users:** RecoverKit now reads the GPU temperature of Intel Arc cards on Windows, so the
GPU temperature limit works on them. This is the first version of Intel support and it has not been
tried on every driver yet. If the temperature stays empty, the debug log (Help > Open debug log
folder) shows which Intel interface was tried and why it failed; please send that log.

### Added
- Folder mode: a "Skip file" button stops the current file and moves to the next one. The file keeps
  its progress, so attacking it later continues where it stopped.
- Folder mode: "Give up on a file after [h] hours [m] minutes" in the folder setup (off by default,
  remembered for the next folder). The time spent on a file still counts after the folder run is
  stopped and continued. Skipped files are listed with the reason and are not retried when the folder
  is continued.
- Attacks that already ran to the end on the same file without finding the password are skipped by
  default, with a log line saying when they ran. Only attacks the engine finished completely count:
  a stopped attack never does, and a changed dictionary or rules file counts as a new attack. A file
  whose chosen attacks all failed before is not attacked ("already tried" in the folder list). Tick
  "Repeat attacks that already failed on this file" in the wizard or the folder setup to run them
  anyway. Needs attack history (on by default).
- When a file was tried before with other attacks, the log lists them with their dates.
- Intel Arc on Windows: GPU temperature, and power and fan when the driver reports them, through
  Intel's Graphics Control Library or Level Zero from the Arc driver. They feed the temperature limit,
  the live view, Preferences and the benchmark report ("GPU sensors" line). With several GPUs, for
  example NVIDIA plus Arc, the temperature limit watches the hottest one.

### Fixed
- With the GPU temperature limit, duty cycle or power limit on, the benchmark showed "not measured"
  for 7-Zip, KeePass, Android backup, PDF R5, OpenDocument, crypto wallets and TrueCrypt RIPEMD-160.
  These formats are now measured with a short timed attack that respects those limits.
- Benchmark rows say when the temperature limit paused the GPU (how often, for how long, hottest
  temperature) or when the duty cycle limited the rate.

## [1.10.0] - 2026-11-30

**Windows 11 users:** if RecoverKit or hashcat does not start, check Smart App Control (Windows Security > App & browser control > Smart App Control settings). It blocks unsigned programs such as RecoverKit and hashcat without a "Run anyway" option, and turning antivirus protection off does not change that. RecoverKit and its installer now detect it and say so.

### Added
- Folder mode: File > Open Folder... (or drop a folder) scans subfolders, lists files with their
  state and runs one attack choice (automatic, a named scenario or custom steps) over all of them,
  one by one without prompts. Stop saves the queue and reopening the folder offers to continue. A
  setup problem that would hit every file, or the same error on two files in a row, pauses the run.
- Every new attack first tries all passwords RecoverKit has already found ("Passwords found
  earlier"), unless "Don't use password cache" is set.
- Attack history: every run is recorded in a local database (`history.db` in the data folder),
  including the password when found (plain text, like the password cache). Browse it in
  Tools > History...; Preferences > Other has "Keep attack history" and "Delete history...".
  Opening a file with history shows a "Tried before" link.

### Fixed
- The "Trying" field showed "stdin" instead of the dictionary for some dictionary attacks.
- hashcat 8's "No OpenCL, Metal, HIP or CUDA compatible platform" error is now recognized and opens
  the Dependencies page where available.
- When Windows Smart App Control blocks hashcat, RecoverKit now says so and explains how to turn it
  off, instead of blaming antivirus software and offering a Repair that cannot help. Other Windows
  application control policies that block hashcat are reported the same way.
- The Windows installer stops with an explanation when Smart App Control is on, because the installed
  app could not start.

## [1.9.1] - 2026-11-17

### Added
- Built-in CPU recovery for Office 2010 and Office 2013-2021 Agile encryption (modes 9500/9600),
  with native SHA-1/SHA-512 paths and independent managed verification. Masks and rule dictionaries
  share work with hashcat on discrete GPUs; diagnostics compare the selected paths before timing.
- A built-in CPU engine for Office 2007, with scalar, AVX2, AVX-512, SHA-NI, NEON and ARM SHA-1
  paths. Masks and dictionaries with rules share work with hashcat by default on discrete GPUs;
  integrated-only systems need an explicit choice or a measured hybrid win.
- Built-in CPU recovery for TrueCrypt and VeraCrypt PBKDF2-SHA512 headers, including cipher
  cascades, hidden headers, masks and rule dictionaries. It runs next to hashcat by default on
  discrete GPUs; integrated-only systems retain hashcat unless hybrid is explicitly selected or
  measured faster. Keyfiles and custom PIM jobs stay on hashcat.

### Changed
- On macOS, PDF R3/R4 128-bit GPU recovery uses a hashcat 8.0.0 kernel with compiler-selected RC4
  unrolling: 35% faster on an M1 Pro through Metal. OpenCL on the same Mac was flat and NVIDIA is
  unmeasured, so Windows and Linux keep hashcat's kernel unless `RECOVERKIT_HASHCAT_PDF_KERNELS=1`
  is set (`=0` turns it off on macOS). R3 40-bit keeps hashcat's original kernel.
- `recoverkit-cli bench-pdf` compares stock/replacement PDF kernels in an isolated engine copy,
  with three-run medians, launch settings and explicit CUDA/OpenCL selection.

### Fixed
- Split ZIP password recovery works with missing parts when the central directory and one complete
  encrypted entry are available. File details list missing parts, and incomplete entries are skipped.
- Benchmark rows no longer repeat the whole setup: each row lists its hashcat arguments and only
  the settings that differ from the Setup section.
- The Setup section shows the NVIDIA driver version for the CUDA device too, instead of "unknown".

## [1.8.0] - 2026-11-16

### Added
- NVIDIA backend selection in Preferences and the CLI (`--nvidia-backend auto|cuda|opencl`)
  for recovery and benchmarks. Automatic keeps CUDA unless a kernel-build failure needs the
  existing OpenCL fallback; explicit CUDA or OpenCL takes priority over measured backend choices.
- Benchmark reports include the engine setup, resolved GPU backends, driver versions and limits.
  On macOS, CLI recovery and native benchmarks print the setup before running.
- Split ZIP archives (.z01, .z02, ..., .zip and .zip.001, .zip.002, ...) open directly,
  including ZIP64: RecoverKit reads the parts in place without joining them. Open any part
  with all the others in the same folder; a missing part is named. ZipCrypto and WinZip AES
  password recovery work across parts. Stay fast key search is unavailable for split ZIPs.

### Changed
- Automatic GPU selection leaves integrated GPUs idle when an enabled dedicated GPU is available.
  A computer with only integrated GPUs still uses them. Explicit device selections and CPU/GPU
  strategies keep their choices, including device selections saved by earlier versions.
- The ZIP kernel benchmark uses the selected physical GPUs and NVIDIA backend. Run it once with
  `--nvidia-backend cuda` and once with `--nvidia-backend opencl` to compare the two backends.
- WinZip AES and WPA now use the built-in CPU engine next to hashcat by default when any active
  GPU is discrete. With only integrated GPUs, hybrid still needs an explicit choice or a measured
  whole-job win. Performance preferences and measured engine choices still apply.

### Fixed
- Starting an update now quits RecoverKit so the installer can run. Before, the window closed but
  the process kept running and the update waited for it.
- Quick hashcat benchmarks pass the extra arguments from Preferences, while filtering the
  optimized-kernel flags as recovery runs do. Reports show the arguments used for each row.
- GPU selection and benchmark labels use the resolved backend device, including its OpenCL ID
  after CUDA fallback, so a CUDA device is no longer reported when the run uses its OpenCL alias.
- The benchmark keeps hashcat's measured speed when hashcat stops at its time limit before sending
  a running status, so a CPU + GPU row no longer shows "not supported on this device" for that
  reason. The debug log names the side that failed when a benchmark rate is unavailable.

## [1.7.2] - 2026-11-16

### Fixed
- A downloaded word list now shows by its name in the dictionary field instead of its full path.
- Preferences now offers the word list library for the default dictionary, including built-in lists.
- Data-folder lists show by file name in the wizard. Deleted library selections are cleared with a note.
- Dictionary and WPA-PMK generation work without a GPU driver for plain lists and masks without rules.
  Combined lists use hashcat when it can run, or a local fallback when no compute backend exists.

## [1.7.1] - 2026-11-16

### Fixed
- The Dictionary Generator and WPA-PMK Generator no longer report an empty file as saved when
  hashcat cannot run, for example on a computer without a GPU driver or CPU runtime. They now
  stop with hashcat's reason and point to Tools > Dependencies.
- Wordlist library: plain messages when the drive is too small for a list or fills up while it
  unpacks, sizes in MB and GB instead of bytes, and the list name no longer appears twice.

## [1.7.0] - 2026-11-16

### Added
- A wordlist library. The "..." button next to each dictionary now opens a window with four tabs:
  the built-in lists, lists you downloaded, the weakpass.com catalog and files on disk. The
  weakpass.com tab lists about 1,700 password lists with search and filters, and shows for each
  one its rank, success rate, size, password lengths, character mix, common patterns, sample
  passwords and how long it would take on your file. Downloads resume after an interruption, are
  checked against weakpass.com's checksums, unpacked once and then work offline. Downloaded lists
  also appear in the dictionary drop-downs.

## [1.6.2] - 2026-11-15

### Added
- 7-Zip archives whose encrypted files are all too large for hashcat (about 8 MB) are no longer
  refused. 7-Zip stores a checksum only for each whole file, so RecoverKit checks such archives
  itself on the processor, without the graphics card: wrong passwords are rejected from the first
  bytes, and the few that pass are confirmed by unpacking the whole file. This is much slower than
  hashcat (on an Apple M1 Pro about 1,000 passwords per second for LZMA and LZMA2, a few hundred
  for uncompressed files); the file's details say why and how fast. Copy, LZMA, LZMA2 and Deflate
  are supported; PPMd, BZip2, filter chains and archives with salted encryption are not.
- An experimental AVX-512 path for TrueCrypt volumes protected with Whirlpool when the processor
  checks passwords (Preferences), off by default until measured on more CPUs. The previous
  processor path remains the default. On supported CPUs the quick benchmark and detailed CPU report
  compare both paths and report any self-test failure.
- RAR 3 archives whose encrypted files are all too large for hashcat are no longer refused (file
  data encrypted with -p; archives with encrypted file names were never limited). RAR 3 stores a
  checksum only for each whole file, so RecoverKit checks such archives itself on the processor,
  without the graphics card: wrong passwords are rejected from the first bytes, and the few that
  pass are confirmed by unpacking the whole file. This is much slower than hashcat (on an Apple M1
  Pro about 2,500 passwords per second for compressed files, 1,600 for stored ones); the file's
  details say why and how fast. A password that passes every check but cannot be confirmed is
  listed as a possible password to try by hand, never as found.
- A built-in processor engine for WPA/WPA2 (including SHA-256 PMKID lines) and WinZip AES. It runs
  only where the detailed performance test measured it faster, alone or next to the graphics card.
  Otherwise hashcat alone stays the default for these formats, because sharing the work with the
  processor made attacks slower.

### Changed
- Repair (when hashcat does not start) first lists what it will do, with the folders involved, and
  starts only when you agree. If the fresh copy still does not start, it explains why and asks
  before putting hashcat in another folder; after such a move it offers to remove the old, unused
  copy. Declining any step leaves everything as it was.
- The speed in the status bar shows every digit ("1 382 456 789 p/s") instead of "1.38 G p/s".
- The Benchmark measures RAR 3 with 4-character passwords instead of 7. RAR 3 hashes the
  password again in each of its 262,144 rounds, so it gets slower as passwords get longer
  (1.32x from 4 to 7 characters); 4 characters is the length other recovery tools' RAR 3 figures
  match. Other formats hash the password once and cost the same at any test length.
- Each Benchmark result names the test password length, and for formats where the GPU and the
  processor work together, what each side measured.
- The detailed performance test measures RAR 3 on the GPU alone, the processor alone and both
  together, as it does for RAR 5 and ZIP.
- Benchmark results name the GPU backend that ran, CUDA, OpenCL or Metal: "Engine: hashcat, GPU
  (CUDA)". An NVIDIA GPU running through OpenCL after a failed CUDA kernel build is listed as
  OpenCL with the reason.
- When the processor and the GPU share an attack, processor threads wait less at the end of each
  batch.

### Fixed
- Dictionary attacks with rules skipped passwords made from words outside a format's length
  limits: hashcat drops such words before it applies the rules. For WPA, which needs at least 8
  characters, "hashcat" with the rule "add !" never became "hashcat!"; in the default WPA scenario
  about a quarter of the rule step's passwords were skipped. RecoverKit now runs these words through
  the rules in an extra pass and tests every result of a valid length, for words up to 256 bytes.
- 7-Zip archives whose encrypted data block is larger than 8 MiB (a solid archive with large files,
  without encrypted file names) were refused with "encrypted streams larger than hashcat's 8 MiB
  limit". The password is now checked against the first files of the block, so only the beginning
  of the block is needed.
- 7-Zip archives whose only checkable data was shorter than 8 bytes (for example a tiny file stored
  without compression) were checked by hashcat with a checksum over those few bytes, which wrong
  passwords can match; RecoverKit only warned that false positives were possible. Such checks now
  cover at least 8 bytes or run on the processor, and every password hashcat reports for a 7-Zip
  archive is confirmed by RecoverKit before it is shown.
- Attacks that RecoverKit feeds to hashcat itself (dictionaries converted on the fly, word
  combinations, national characters) showed "0s" left and a full progress bar. They now show the
  progress and time left from the number of candidates RecoverKit sends.
- On PCs with an AMD integrated GPU, the details log no longer shows hashcat's notes that the AMD HIP
  runtime is missing. They were harmless: such GPUs run through OpenCL. The notes stay in the debug
  log.
- NVIDIA: RecoverKit now asks the driver itself for its CUDA version and uses nvidia-smi only as a
  fallback. Where nvidia-smi gave no version, a CUDA Toolkit newer than the driver was not hidden
  from hashcat, every CUDA kernel build failed and the GPU ran through OpenCL; the dependencies page
  then called the driver "too old or unknown" and offered no CUDA compiler.
- A stopped and resumed processor attack no longer tests again work it had already finished.

## [1.6.1] - 2026-11-14

### Added
- Split 7-Zip archives (.7z.001, .7z.002, ...) open directly: RecoverKit reads the parts as one
  archive, without joining them on disk. Open any part; a missing part is named.
- When hashcat does not start at all, the dependencies page offers Repair: it stops hashcat
  processes left from earlier attempts, copies hashcat again and checks that it starts. If the
  copy still does not start while the hashcat that came with RecoverKit does, antivirus software
  is holding that folder, and Repair moves hashcat to a RecoverKit folder in your user folder
  (`C:\Users\<you>\RecoverKit`) and uses it from there. If hashcat starts nowhere, it says where to allow it.

### Fixed
- NVIDIA GPUs: with a CUDA Toolkit newer than the graphics driver installed (for example toolkit 13.5
  with a driver for CUDA 13.3), every attack stopped with "hashcat could not compile the attack
  kernel": hashcat used the toolkit's compiler, whose code the driver rejects. hashcat no longer sees
  compilers newer than the driver, and uses RecoverKit's own CUDA compiler when it is installed. The
  dependencies page names such a toolkit and offers RecoverKit's compiler.
- If a CUDA kernel still fails to build, the attack no longer stops: RecoverKit switches that GPU to
  OpenCL, says so in the log with hashcat's reason, and starts the step again. CUDA stays off on that
  PC until the NVIDIA driver or RecoverKit changes, or RecoverKit's CUDA compiler is installed.

## [1.6.0] - 2026-11-14

### Changed
- The Windows portable version is now fully portable: it runs the hashcat in its own folder
  instead of copying it to `%APPDATA%`, and keeps settings, recovered passwords, sessions and logs
  in a `userdata` folder next to `RecoverKit.exe`.

### Fixed
- When hashcat did not answer at start, the dependencies page only said "hashcat did not finish in
  time". It now says whether hashcat did not start at all (usually antivirus software holding or
  blocking it, with the folder to allow) or started but hung while listing the graphics cards (a
  driver), and what to do.
- On a Mac, a password search on an OpenOffice 1.x-3.x document (ODF 1.1, Blowfish) could end
  without finding a password that was in the list or mask: 1.5.0 ran it through Metal, where
  hashcat skips such candidates. It runs on OpenCL again, as in 1.4.1.

## [1.5.0] - 2026-11-14

### Added
- One dependencies page (Tools > Dependencies) shows hashcat, NVIDIA's CUDA compiler and Intel's CPU
  runtime as green, yellow or red lights and installs what is missing with one "Install all" button
  after you accept the licenses. It appears at start only when something needs attention and stays
  hidden otherwise; optional items you skip are remembered. It replaces the separate download prompts.
- hashcat 8.0.0 is now included in the Windows installer and portable zip, as it already was on the
  Mac, and is set up silently at first start. The Windows build downloads and verifies the official
  archive (7-Zip is needed on the build machine; `-HashcatArchive` allows an offline build).
- Help > Check for updates now installs a newer version from here: the release file is downloaded,
  checked against its published SHA-256 and installed (the installer on Windows, the app bundle on
  Macs, the folder of a portable copy), and RecoverKit starts again. The download page remains the
  fallback for installations it cannot update in place.
- RecoverKit checks for a newer version when it starts, at most once an hour. When one is out, an
  Update button appears in the toolbar: one click downloads, verifies and installs it. The check can
  be turned off in Preferences > Other.
- The processor now helps the graphics card in dictionary attacks too, not only in brute force:
  RAR 5, RAR 3, PDF 1.7 level 8 and TrueCrypt (Whirlpool) dictionaries, with or without rules, are
  shared between hashcat on the GPU and the built-in CPU engine. On an M1 Pro a RAR 5 dictionary job
  of 9.6 million candidates finished in 10 to 11 minutes instead of 14 to 16.
- Classic ZIP archives with eight or more encrypted files are searched about three times faster on
  the GPU: the graphics card checks only each file's check byte and the processor confirms the few
  candidates that pass (measured on an M1 Pro with an archive of 25 large photos). RecoverKit
  measures both methods before the first ZIP attack and keeps the faster one.
- Dictionary attacks on RAR 3, 7-Zip and PDF 1.7 level 8 use hashcat's faster "optimized" kernels,
  about twice the speed for RAR 3 and 7-Zip. Words too long for those kernels are tested in a second
  pass, so nothing is skipped.
- Classic ZIP on the processor is 2 to 7 times faster when it works next to the GPU, and faster for
  masks whose last position has few characters (M1 Pro).
- RAR 3 on the processor is about twice as fast for masks that end in fixed characters, for example
  `?l?l?l?l2024`.
- RAR 3 has a wider code path for processors with AVX-512. It checks itself against known answers
  when it is first used and runs only when they match. The detailed performance test reports the
  AVX2 and AVX-512 rates side by side ("Wide vector paths"), and the Benchmark shows which processor
  path ran.

### Removed
- The run-time hashcat download and the 7-Zip extractor (7zr.exe) download. The "Download hashcat",
  "Download CPU runtime" and "Download NVIDIA CUDA compiler" items in the Tools menu are replaced by
  Tools > Dependencies, and "Install hashcat" in `recoverkit-cli` only copies the bundled build or
  `--from <folder>`. In Preferences the hashcat "Download/Install" button is now "Default".

### Fixed
- Classic ZIP archives whose encrypted files are all larger than 320 KB (for example photos) were
  searched by the built-in CPU engine at about 16 million passwords per second instead of hundreds
  of millions: every candidate that passed the 12-byte header check (1 in 256) was confirmed by
  decrypting the whole file. Such candidates are now rejected by the other files' headers and by
  the beginning of the compressed data first, which takes a fraction of a microsecond.
- After upgrading from an earlier RecoverKit, the hashcat 7.1.2 it had installed stayed in use.
  RecoverKit's fast ZIP GPU kernels need hashcat 8.0.0, so ZIP attacks silently ran on the CPU.
  The copy an earlier RecoverKit installed now gives way to the bundled hashcat 8.0.0. When the hashcat
  in use is your own and older (a path set in Preferences, Homebrew, PATH), the dependencies page
  shows it as a yellow light with a switch to the bundled copy, and the attack log says why the GPU
  kernels are not used. Your own hashcat is left in place, and skipping the switch on the start page
  is remembered until that hashcat changes.
- An attack step that a large ZIP file cannot run on the CPU (rules, extra hashcat options) ended
  the whole recovery with an error. The step is skipped with the reason and the other steps run.
- On a Mac, a RAR 3 or PDF 1.7 Level 8 dictionary attack could end without finding a password that
  was in the list: hashcat skipped candidates on Apple's OpenCL without reporting an error. Every
  format now runs through Metal, which found the password in every test run.
- The Benchmark showed 7-Zip and Electrum wallets as "not supported on this device" with hashcat 8.

## [1.4.1] - 2026-11-13

### Fixed
- The fast key search for classic ZIP archives (Stay's attack) could include a damaged (cut off) or
  very large file of the archive and then fail. Such files are skipped again, as in 1.3.0.

## [1.4.0] - 2026-11-13

### Added
- Detailed performance test (Tools > Benchmark): measures every engine and device on this computer in
  about two minutes, saves a report to send to the developers, and can save test files for comparing
  RecoverKit with another program. "Thorough" runs the full, much slower measurement.
- RecoverKit learns the fastest method for each format on this computer (GPU, CPU or both, number of
  CPU workers, GPU interface) from the detailed test, or by measuring for a few seconds before the
  first attack on a format. Preferences shows this performance profile and can reset it; your own
  settings always win.
- Faster classic ZIP (ZipCrypto) recovery on the CPU of Apple silicon Macs: about 44% faster on an
  M1 Pro.
- 7-Zip archives (.7z), with visible or encrypted file names, solid or not, and self-extracting.
- KeePass databases: KeePass 1 (.kdb) and KeePass 2 / KeePassXC (.kdbx, including KDBX 4 with
  Argon2), with an optional keyfile.
- Cryptocurrency wallets: Ethereum keystore files, Electrum, MetaMask vaults and Blockchain.com
  wallet backups.
- Encrypted Android backups (.ab) made with adb or Helium.
- Instant unlocks, no attack needed:
  - Access 97-2003 database passwords are shown right away.
  - Word 6/95, Excel 5/95 and Office 97-2003 "XOR" passwords are shown right away.
  - Excel files encrypted with Excel's built-in default password ("VelvetSweatshop") or an empty
    password are recognized, and .xlsx copies can be saved without it.
  - Excel sheet and workbook protection, Word editing restrictions and "password to modify" are
    removed into a saved copy (.xlsx, .xls, .ods, .docx, .doc, .odt); old-style Excel and Word
    protection also shows a password the program accepts.
  - PDF printing and copying restrictions are removed into a saved copy when the PDF opens without
    a password.
  - A file with several restrictions can be saved once without all of them.
- PDF files encrypted with 40-bit RC4 at revision 3 get their own, faster password search.
- Hybrid CPU + GPU: brute-force and mask attacks on formats with a built-in kernel run hashcat on
  every GPU and the built-in CPU engine at the same time, on separate parts of the passwords, with
  rebalancing and exact resume (on by default, Preferences > Performance, CLI `--no-hybrid`).
  Optional: hashcat's CPU device next to the GPUs for other formats (`--hashcat-cpu`).
- Built-in CPU engine for RAR 5 archives: brute-force and mask attacks run on the CPU (16 passwords
  at once with AVX-512, 8 with AVX2 or on Apple silicon), and next to hashcat on the GPU in hybrid
  runs. On an Apple M1 Pro a hybrid run reached about 13,000 passwords per second against 11,000 on
  the GPU alone.
- Faster classic ZIP (ZipCrypto) recovery on GPUs: RecoverKit's own hashcat kernels for brute-force,
  mask and dictionary attacks no longer slow down with the size of the attacked file. `recoverkit-cli bench-zip`
  compares them with hashcat's on each device.
- Windows: Tools > Download NVIDIA CUDA compiler (NVRTC) lets hashcat use CUDA on NVIDIA GPUs
  without installing the CUDA Toolkit.

### Changed
- hashcat 8.0.0 instead of 7.1.2. On Macs, ZIP archives with compressed files and large Electrum
  wallets now run on the GPU.
  hashcat 8 ignores the Workload setting (it always uses the former level 3).

### Fixed
- Classic ZIP archives whose encrypted files are all larger than 320 KB (for example camera photos)
  failed every GPU attack with "Token length exception" and "No hashes loaded". The GPU now checks the
  beginning of the file and every hit is checked against the whole file; large uncompressed files are
  searched by the built-in CPU engine.
- hashcat's notes about a missing AMD HIP or CUDA installation were shown as the error instead of the
  real cause. The real cause is now shown in plain words, and NVIDIA GPUs that fall back to OpenCL get
  a pointer to Tools > Download NVIDIA CUDA compiler.
- A GPU error in the middle of an attack (seen on Macs while another program used the GPU) ended the
  attack. RecoverKit now resumes from the last checkpoint, up to three times in a row.
- A resumed attack ran without hashcat's optimized kernel (RAR 3 about 1.8 times slower).
- Masks longer than the optimized kernel allows for a format (for example 21 or more characters for
  RAR 3) were skipped by hashcat without being searched. RecoverKit now uses the slower kernel for them.
- "CPU only" on Windows PCs without a CPU OpenCL runtime failed with "Failed to initialize AMD HIP
  RTC library" (or no devices). hashcat now skips the GPU-only CUDA and HIP interfaces in that mode,
  and RecoverKit explains the missing CPU runtime and offers to download it.
- GPUs that hashcat uses through CUDA or HIP were not recognized as GPUs.
- Resuming a built-in CPU engine attack could skip candidates the threads had in hand at the stop.
- On macOS the built-in engine ran on the efficiency cores at the default priority (up to four times
  slower).
- Classic ZIP (ZipCrypto): a wrong password that happened to pass the check of the one attacked file
  (with fast GPUs, about every few minutes for a stored file) stopped the attack and was reported as
  the password. Every hit is now checked against the archive's other encrypted files, and the search
  goes on when it fails; cached passwords are checked the same way. For an archive with a single
  stored file the information pane says to confirm the password by opening the archive.

## [1.3.0] - 2026-11-12

### Added
- Redesigned main window: drop zone for files, labelled toolbar icons, a file card with the
  format and protection, and a status bar with what is being tried, speed, time left and progress.
- Live attack view: a progress ring for the current step, the steps of the plan as chips, and a
  speed graph for the last minute. The text log is under "Show details".
- Wizard: recovery methods are cards with a time estimate for the opened file, a step trail, and a
  quick "Measure speed" button with a countdown when no speed has been measured yet.
- New "Password found" dialog with Hide/Show and a copy confirmation.
- GPU temperature guard (optional): pauses the attack when the GPU reaches a set temperature and
  resumes after it cools by a set amount. Works on Apple silicon (built-in sensors) and on GPUs that
  report temperature. hashcat's own over-temperature abort is set 10 °C above the limit as a backup.
- GPU load choice (optional): let the GPU work all the time, 75%, half or 25% of the time.
- NVIDIA power limit (optional, Windows and Linux): sets a real power limit with `nvidia-smi`
  during an attack and restores it afterwards. RecoverKit explains why administrator rights are
  needed before Windows asks; RecoverKit itself keeps running without them.
- Fast key search for classic ZIP archives made by WinZip 8 and older and other Info-ZIP-based
  zippers on Windows (Stay's attack): with five or more encrypted files it recovers the archive's
  keys in minutes without guessing the password and writes a password-free copy. It runs first in
  the ZIP plan and can be turned off in Preferences > Key search.
- CLI options `--temp-limit`, `--temp-hysteresis`, `--gpu-duty` and `--power-limit`.

### Changed
- The Benchmark window and the wizard use the same speed measurement, so both feed the time
  estimates.

## [1.2.0] - 2026-11-12

### Added
- macOS version for Apple silicon (arm64), as a .dmg. Uses the Apple GPU through Metal and a CPU
  engine tuned for the chip's NEON and crypto instructions. Requires macOS 15 or later.
- New cross-platform interface (Avalonia) on Windows and macOS.
- TrueCrypt and VeraCrypt: keyfiles and a custom VeraCrypt PIM in File > Open As.
- RAR 3 archives whose file names are visible (only the file contents are encrypted).

### Fixed
- RAR 3 archives with encrypted file names could never be cracked: the wrong header was used.
- A failing hashcat check of the password cache could be reported as a found password.
- A shortened hash could appear in the debug log even with hashes masked.

## [1.1.0] - 2026-11-12

### Added
- Built-in CPU engine for TrueCrypt volumes protected with Whirlpool, about 2.3 times faster than
  hashcat on the processor.

## [1.0.0] - 2026-11-12

First release, for Windows.

- Opens Microsoft Office (97 to Microsoft 365), PDF, ZIP (classic and WinZip AES), RAR 3 and RAR 5,
  OpenDocument, TrueCrypt and VeraCrypt volumes, encrypted iPhone/iPad backups and WPA/WPA2
  handshakes, plus any hash hashcat supports through File > Open As.
- Brute-force, mask and dictionary attacks with word-variation rules, ready-made plans, pause and
  resume, and a cache of found passwords.
- GPU acceleration through hashcat, and a built-in CPU engine for ZIP, Office 97-2003, PDF and RAR 3.
- Guaranteed 40-bit key search for Office 97-2003 and early PDF files.
- Benchmark with an HTML report, word list and Wi-Fi table generators, and update checks on request.

[1.12.1]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.12.1
[1.12.0]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.12.0
[1.11.0]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.11.0
[1.10.0]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.10.0
[1.9.1]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.9.1
[1.8.0]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.8.0
[1.7.2]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.7.2
[1.7.1]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.7.1
[1.7.0]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.7.0
[1.6.2]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.6.2
[1.6.1]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.6.1
[1.6.0]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.6.0
[1.5.0]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.5.0
[1.4.1]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.4.1
[1.4.0]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.4.0
[1.3.0]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.3.0
[1.2.0]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.2.0
[1.1.0]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.1.0
[1.0.0]: https://github.com/007hacky007/RecoverKit/releases/tag/v1.0.0
