using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using RecoverKit.App.Ui;
using RecoverKit.Core;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.Folder;
using RecoverKit.Core.Formats;
using RecoverKit.Core.Hashcat;
using RecoverKit.Core.History;

namespace RecoverKit.App.Views;

/// <summary>
/// Folder mode: every protected file of a folder attacked in turn with one attack choice, without
/// questions per file. A strip above the live view shows how far the run got.
/// </summary>
public sealed partial class MainWindow
{
    private FolderQueue? _folderQueue;          // the run shown in the strip
    private FolderItem? _folderCurrent;
    private bool _folderActive, _folderStop;
    /// <summary>Why the current file is being skipped (Skip file or the time limit), until the folder loop handles it.</summary>
    private string? _folderSkip;
    private DateTime _folderTick;
    /// <summary>When the folder queue was last saved, so a running file's elapsed time is saved at least every minute.</summary>
    private DateTime _folderSaved;
    private Button _stripSkip = null!;
    private readonly TextBlock _stripLimit = new() { FontSize = 12, VerticalAlignment = VerticalAlignment.Center, FontFeatures = Ui.Styles.TabularDigits };
    private FolderWindow? _folderList;
    /// <summary>Passwords found in this session's folder runs, by file path (shown when the history is off).</summary>
    private readonly Dictionary<string, string> _folderPasswords = new();
    private Border _folderStrip = null!;
    private readonly TextBlock _stripFolder = new() { FontSize = 12, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis, MaxWidth = 260 };
    private readonly TextBlock _stripFile = new() { FontSize = 12, FontWeight = FontWeight.SemiBold, VerticalAlignment = VerticalAlignment.Center, TextTrimming = TextTrimming.CharacterEllipsis };
    private readonly TextBlock _stripCounts = new() { FontSize = 12, VerticalAlignment = VerticalAlignment.Center, FontFeatures = Ui.Styles.TabularDigits };

    /// <summary>The folder strip at the top of the file pane, hidden until a folder runs.</summary>
    private void BuildFolderStrip()
    {
        var show = L.Button("Show list", ShowFolderList, 0);
        show.Classes.Add("tool");
        show.Padding = new Thickness(8, 3);
        show.FontSize = 12;
        show.Foreground = Palette.LinkBrush;
        show.VerticalAlignment = VerticalAlignment.Center;
        _stripSkip = L.Button("Skip file", () => SkipFolderFile("Skipped by user"), 0);
        _stripSkip.Classes.Add("tool");
        _stripSkip.Padding = new Thickness(8, 3);
        _stripSkip.FontSize = 12;
        _stripSkip.Foreground = Palette.LinkBrush;
        _stripSkip.VerticalAlignment = VerticalAlignment.Center;
        _stripSkip.IsEnabled = false;
        _stripLimit.Foreground = Palette.DimBrush;
        _stripLimit.IsVisible = false;
        // Two lines, so the file name, the counts, the time left and both buttons fit at the window's minimum width.
        var grid = L.Grid("Auto,*,Auto,Auto", rowSpacing: 2, columnSpacing: 14);
        grid.Put(_stripFolder, 0, 0);
        grid.Put(_stripFile, 0, 1);
        var second = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 14, Children = { _stripCounts, _stripLimit } };
        grid.Put(second, 1, 0, colSpan: 2);
        grid.Put(_stripSkip, 0, 2, rowSpan: 2);
        grid.Put(show, 0, 3, rowSpan: 2);
        _folderStrip = new Border
        {
            Padding = new Thickness(16, 5, 10, 5), Background = Palette.BandBrush, BorderBrush = Palette.LineBrush,
            BorderThickness = new Thickness(0, 0, 0, 1), Child = grid, IsVisible = false,
        };
        DockPanel.SetDock(_folderStrip, Dock.Top);
        _filePane.Children.Insert(0, _folderStrip);
    }

    private void HideFolderStrip()
    {
        _folderStrip.IsVisible = false;
        _folderList?.Close();
    }

    private void UpdateFolderStrip()
    {
        if (_folderQueue is not { } q) { _folderStrip.IsVisible = false; return; }
        _folderStrip.IsVisible = true;
        _stripFolder.Inlines = [new Run("Folder: ") { Foreground = Palette.DimBrush }, new Run(q.Folder)];
        ToolTip.SetTip(_stripFolder, q.Folder);
        var (found, notFound, _, _, _, left, userSkipped) = q.Counts();
        var attacked = q.Items.Where(i => i.State is not (FolderItemState.NotProtected or FolderItemState.Unreadable)).ToList();
        if (_folderActive && _folderCurrent is { State: FolderItemState.Pending } current)
        {
            _stripFile.Text = $"File {attacked.IndexOf(current) + 1} of {attacked.Count}: {Path.GetFileName(current.Path)}";
            left--;
        }
        else _stripFile.Text = _folderActive ? "Starting..." : left == 0 ? "Folder finished" : "Folder stopped";
        _stripCounts.Inlines =
        [
            new Run("found ") { Foreground = Palette.DimBrush }, new Run(found.ToString()) { Foreground = found > 0 ? Palette.SuccessBrush : Palette.ForegroundBrush },
            new Run("   not found ") { Foreground = Palette.DimBrush }, new Run(notFound.ToString()),
            new Run("   left ") { Foreground = Palette.DimBrush }, new Run(Math.Max(0, left).ToString()),
        ];
        if (userSkipped > 0)
        {
            _stripCounts.Inlines.Add(new Run("   skipped ") { Foreground = Palette.DimBrush });
            _stripCounts.Inlines.Add(new Run(userSkipped.ToString()) { Foreground = Palette.WarningBrush });
        }
        _stripSkip.IsEnabled = _folderActive && _folderSkip is null;
        UpdateFolderLimit();
        _folderList?.Refresh(_folderActive ? _folderCurrent?.Path : null);
    }

    /// <summary>"left on this file: 1 h 12 min" while a file of a folder with a time limit is attacked.</summary>
    private void UpdateFolderLimit()
    {
        if (_folderActive && _folderQueue?.TimeLimit is { } limit && _folderCurrent is { State: FolderItemState.Pending } item)
        {
            var left = limit - item.Elapsed;
            if (left < TimeSpan.Zero) left = TimeSpan.Zero;
            _stripLimit.Text = "left on this file: " + FolderQueue.LimitText(TimeSpan.FromMinutes(Math.Ceiling(left.TotalMinutes)));
            _stripLimit.IsVisible = true;
        }
        else _stripLimit.IsVisible = false;
    }

    /// <summary>
    /// Skip file or the time limit: gives up the current file of the folder run and goes on with the next one. Cancels the
    /// attack like Stop does (its session state is saved, so the file can be resumed on its own later).
    /// </summary>
    private void SkipFolderFile(string reason)
    {
        if (!_folderActive || _folderStop || _folderSkip is not null) return;
        _folderSkip = reason;
        _stripSkip.IsEnabled = false;
        DebugLog.Info("Folder run: skipping the current file: " + reason);
        if (_cts is null) return;   // detection or setup: the folder loop skips the file before attacking it
        Line("Please wait while skipping this file...", Palette.DimBrush);
        _cts.Cancel();
    }

    /// <summary>Every second of a folder run: charges the time to the current file and gives it up at the time limit.</summary>
    private void OnFolderTimer()
    {
        ChargeFolderClock();
        if (!_folderActive || _folderQueue is not { } q || _folderCurrent is not { State: FolderItemState.Pending } item) return;
        UpdateFolderLimit();
        if (q.TimeLimit is { } limit && item.Elapsed >= limit)
            SkipFolderFile("Time limit " + FolderQueue.LimitText(limit) + " reached");
        else if (DateTime.UtcNow - _folderSaved >= TimeSpan.FromSeconds(60))
        {
            // A crash or power loss then costs at most a minute of the file's elapsed time.
            _folderSaved = DateTime.UtcNow;
            try { q.Save(FolderQueue.DefaultPath); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                DebugLog.Warn("The folder run could not be saved: " + ex.Message);
            }
        }
    }

    /// <summary>Adds the wall-clock time since the last call to the current file, while it is pending (paused time included).</summary>
    private void ChargeFolderClock()
    {
        var now = DateTime.UtcNow;
        if (_folderActive && _folderCurrent is { State: FolderItemState.Pending } item && now > _folderTick) item.Elapsed += now - _folderTick;
        _folderTick = now;
    }

    /// <summary>The pending skip reason, cleared; null when no skip was asked for or Stop overrides it.</summary>
    private string? TakeFolderSkip()
    {
        var reason = _folderSkip;
        _folderSkip = null;
        return _folderStop || _closeConfirmed ? null : reason;
    }

    /// <summary>Marks <paramref name="item"/> skipped (unless it is already finished), logs why and saves the queue.</summary>
    private void SkipFolderItem(FolderQueue queue, FolderItem item, string reason)
    {
        queue.Skip(item, reason);
        if (item.State == FolderItemState.Skipped)
            Log(LogKind.Warning, $"{Path.GetFileName(item.Path)}: {reason}; going on with the next file.");
        SaveFolderQueue(queue);
        SetRunning(true);
        UpdateFolderStrip();
    }

    private void ShowFolderList()
    {
        if (_folderQueue is null) return;
        _folderList?.Close();
        var w = new FolderWindow(_folderQueue, FolderPassword) { CurrentPath = _folderActive ? _folderCurrent?.Path : null };
        w.Closed += (_, _) => { if (_folderList == w) _folderList = null; };
        _folderList = w;
        w.Show(this);
    }

    /// <summary>A found file's password: from the history when it is kept, otherwise from this session's run.</summary>
    private string? FolderPassword(FolderItem item)
    {
        if (_settings.KeepHistory && item.FileKey is { } key)
        {
            try
            {
                if (_history.Runs(fileKey: key).FirstOrDefault(r => r.Outcome is SessionOutcome.Found or SessionOutcome.FoundInCache && r.Password is not null) is { } run)
                    return run.Password;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException) { DebugLog.Warn("Could not read the attack history: " + ex.Message); }
        }
        return _folderPasswords.GetValueOrDefault(item.Path);
    }

    private async void OpenFolderDialog()
    {
        if (_cts is not null || _busyDialog) return;
        var path = await Pick.FolderPath(this, _settings.LastOpenedDirectory);
        if (path is not null) await OpenFolderAsync(path);
    }

    private static bool SameFolder(string a, string b)
    {
        static string Norm(string p) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(p));
        return string.Equals(Norm(a), Norm(b), OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);
    }

    /// <summary>File > Open Folder or a dropped folder: continue the saved run of the folder, or scan it and ask for the attack.</summary>
    private async Task OpenFolderAsync(string folder)
    {
        if (_depsPage is { } page)
        {
            if (page.Installing) { await Warn("Wait until the installation finishes."); return; }
            page.Skip();
        }
        if (_cts is not null || _folderActive) { await Warn("Stop the current attack first."); return; }
        if (_busyDialog || !await RequireHashcatAsync()) return;
        _settings.LastOpenedDirectory = folder;
        FolderQueue? queue = null;
        if (FolderQueue.Load(FolderQueue.DefaultPath) is { } saved && SameFolder(saved.Folder, folder) && saved.Counts().Left is var left and > 0)
        {
            MsgResult answer;
            _busyDialog = true;
            try
            {
                answer = await Msg.Show(this, $"Continue the previous run of this folder? ({left} file{(left == 1 ? "" : "s")} left)",
                    AppName, MsgButtons.YesNoCancel, MsgIcon.Question);
            }
            finally { _busyDialog = false; }
            if (answer == MsgResult.Cancel) return;
            if (answer == MsgResult.Yes) queue = saved;
        }
        if (queue is null)
        {
            var w = new FolderWindow(folder, _settings, LoadScenarios(), ChooseCustomStepsAsync);
            _busyDialog = true;
            try { await w.ShowDialog(this); }
            finally { _busyDialog = false; }
            if (w.Result is null) return;
            queue = w.Result;
        }
        await RunFolderAsync(queue);
    }

    /// <summary>"Custom steps": the wizard on one file of the folder; its steps are used for every file.</summary>
    private async Task<List<AttackSpec>?> ChooseCustomStepsAsync(Window owner, string path)
    {
        var det = await Task.Run(() => FormatDetector.Detect(path));
        if (det.Target is null)
        {
            await Msg.Warn(owner, det.Message ?? "Nothing to attack in " + Path.GetFileName(path) + ".");
            return null;
        }
        var w = new WizardWindow(det.Target, det.FilePath, LoadScenarios(), _settings, new PlannerContext
        {
            DataPath = _settings.DataPath, HashcatDir = _hashcat?.Directory, DefaultDictionary = _settings.DefaultDictionary,
        }, _hashcat, devices: _devices);
        bool ok = await w.ShowDialog<bool>(owner) && w.Steps.Count > 0;
        DebugLog.Info(ok ? $"Folder custom steps: {w.Steps.Count} step(s): " + string.Join(" | ", w.Steps.Select(s => s.Describe())) : "Folder custom steps cancelled");
        return ok ? w.Steps.ToList() : null;
    }

    private void SaveFolderQueue(FolderQueue queue)
    {
        _folderSaved = DateTime.UtcNow;
        try { queue.Save(FolderQueue.DefaultPath); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log(LogKind.Warning, "The folder run could not be saved: " + ex.Message);
        }
    }

    /// <summary>
    /// Attacks the pending files of <paramref name="queue"/> in order, saving the queue after each one. Stops on
    /// Stop and pauses on an error that would hit every file (keeping that file pending).
    /// </summary>
    private async Task RunFolderAsync(FolderQueue queue)
    {
        _folderQueue = queue;
        _folderCurrent = null;
        _folderActive = true;
        _folderStop = false;
        _folderSkip = null;
        _busyDialog = true;   // nothing else may start between two files
        _generatorView = true;
        _current = null;
        Title = $"{AppName} - {Path.GetFileName(Path.TrimEndingDirectorySeparator(queue.Folder))}";
        ClearInfo();
        ResetStatus();
        HideLive();
        UpdatePane();
        SetRunning(true);
        UpdateFolderStrip();
        DebugLog.Info($"Folder run: {queue.Items.Count} file(s), choice {queue.Choice}, position {queue.Position}" +
                      (queue.TimeLimit is { } limit ? ", time limit " + FolderQueue.LimitText(limit) : ""));
        Line($"Folder: {queue.Folder}", bold: true);
        var scenarios = LoadScenarios();
        if (queue.Choice is not (FolderPlan.Automatic or FolderPlan.Custom) && scenarios.All(s => s.Name != queue.Choice))
            Log(LogKind.Warning, $"Scenario \"{queue.Choice}\" no longer exists; using each file's default scenario.");
        // A continued run: files that ended without a password for a target they no longer have are attacked again.
        var again = await Task.Run(() => queue.ResetChangedTargets(p => FormatDetector.Detect(p).Target));
        foreach (var r in again)
            Log(LogKind.Info, $"{Path.GetFileName(r.Path)}: the file changed or is checked differently since it was tried; it is attacked again.");
        if (again.Count > 0) UpdateFolderStrip();
        SaveFolderQueue(queue);

        bool environmentError = false, stopped = false, repeated = false, failed = false;
        string? lastError = null;
        string? previousError = null;   // error of the previous attacked file, when it ended with one
        var neverBatch = new HashSet<string>(StringComparer.Ordinal);   // files found not batchable in this run, so they are not detected again
        var batchOffModes = new HashSet<int>();   // hashcat modes a batch failed on in this run
        (PowerLimitSession? Session, bool Cancelled) power = (null, false);
        var timer = new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Background, (_, _) => OnFolderTimer());
        try
        {
            power = await PowerLimitGate.StartAsync(_settings, _devices, r => PowerLimitWindow.AskAsync(this, r), (k, m) => Log(k, m), CancellationToken.None);
            if (power.Cancelled)
            {
                Log(LogKind.Warning, "Folder run cancelled.");
                stopped = true;
                return;
            }
            while (!_folderStop && !_closeConfirmed && queue.Next() is { } item)
            {
                queue.Position = queue.Items.IndexOf(item);
                _folderCurrent = item;
                _folderSkip = null;
                _folderTick = DateTime.UtcNow;
                timer.Start();
                UpdateFolderStrip();
                Detection det;
                try { det = await Task.Run(() => FormatDetector.Detect(item.Path)); }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    det = new Detection { FilePath = item.Path, Message = ex.Message };
                }
                if (_folderStop || _closeConfirmed) { ChargeFolderClock(); SaveFolderQueue(queue); stopped = true; break; }
                Line();
                if (TakeFolderSkip() is { } skipReason)
                {
                    ChargeFolderClock();
                    SkipFolderItem(queue, item, skipReason);
                    previousError = null;
                    continue;
                }
                if (det.Target is not { } target)
                {
                    Log(LogKind.Error, $"{Path.GetFileName(item.Path)}: {det.Message ?? "nothing to attack."}");
                    queue.Complete(item, new SessionResult { Outcome = SessionOutcome.Error, Error = det.Message ?? "Nothing to attack." });
                    previousError = null;
                    SaveFolderQueue(queue);
                    continue;
                }
                item.FileKey = SessionState.KeyFor(target);
                item.Format = target.FormatName;
                DebugLog.Info($"Folder file {queue.Position + 1}/{queue.Items.Count}: type={det.TypeName}, format={target.FormatId}, modes={string.Join(",", target.Modes)}");
                DebugLog.IncludeHashes = _settings.DebugLogIncludeHashes;
                DebugLog.RegisterHashes(target.HashLines);
                ShowDetectionInfo(det, clear: false);
                SetRunning(true);

                // Rebuilt for every file, so passwords found in earlier files are tried first.
                var steps = FolderPlan.StepsFor(queue, target, scenarios, KnownPasswords.Step(_settings));
                if (steps.Count == 0)
                {
                    Log(LogKind.Error, "No attack steps for this file.");
                    queue.Complete(item, new SessionResult { Outcome = SessionOutcome.Error, Error = "No attack steps for this file." });
                    previousError = null;
                    SaveFolderQueue(queue);
                    continue;
                }
                var plan = await CheckRepeatsAsync(target, steps, queue.RepeatFailed);
                if (_folderStop || _closeConfirmed) { ChargeFolderClock(); SaveFolderQueue(queue); stopped = true; break; }
                if (TakeFolderSkip() is { } setupSkip)
                {
                    ChargeFolderClock();
                    SkipFolderItem(queue, item, setupSkip);
                    previousError = null;
                    continue;
                }
                var saved = SessionState.Load(_settings, target);
                // An interrupted attack continues when it ran the folder's steps, possibly without some the repeat check
                // skips (steps that failed before it started, or that it finished itself before it was stopped).
                bool resume = saved is not null && FolderPlan.CanResume(saved.Steps, steps, plan?.Skipped.Select(x => x.Step).ToList() ?? []);
                if (saved is not null && !resume) Log(LogKind.Info, "An interrupted attack of this file used other steps; starting the folder's steps.");

                if (!resume && plan is { AllSkipped: true })
                {
                    LogRepeatPlan(plan, steps.Count);
                    Log(LogKind.Warning, HistoryText.AllTriedLine);
                    item.State = FolderItemState.AlreadyTried;
                    item.Message = "Every attack already failed on this file";
                    FolderBatcher.AdvancePositionToNextPending(queue, queue.Items.IndexOf(item));
                    previousError = null;
                    SaveFolderQueue(queue);
                    UpdateFolderStrip();
                    continue;
                }

                // Group other pending files with the same hashcat mode so hashcat attacks them in a single pass. Not with a time
                // limit (it is charged to one file) and not for a mode a batch already failed on in this run.
                var batch = new List<(FolderItem Item, Detection Det, HashTarget Target)> { (item, det, target) };
                if (!resume && !_settings.DontUsePasswordCache && queue.TimeLimit is null
                    && FolderBatcher.CanBatch(target) && !batchOffModes.Contains(target.Modes[0])
                    && (plan is null || plan.Skipped.Count == 0))
                {
                    var batcher = new FolderBatcher(target);
                    bool? currentCached = null;
                    int curIdx = queue.Items.IndexOf(item);
                    for (int bi = curIdx + 1; bi < queue.Items.Count && batch.Count < MaxBatchFiles; bi++)
                    {
                        var other = queue.Items[bi];
                        if (other.State != FolderItemState.Pending || neverBatch.Contains(other.Path)) continue;
                        if (!string.Equals(other.Format, target.FormatName, StringComparison.Ordinal)) continue;
                        Detection otherDet;
                        try { otherDet = await Task.Run(() => FormatDetector.Detect(other.Path)); }
                        catch (Exception ex) when (ex is not OutOfMemoryException) { neverBatch.Add(other.Path); continue; }
                        if (otherDet.Target is not { } otherTarget || !FolderBatcher.CanBatch(otherTarget)) { neverBatch.Add(other.Path); continue; }
                        if (!FolderBatcher.CanPair(target, otherTarget)) continue;
                        if (SessionState.Load(_settings, otherTarget) is not null) { neverBatch.Add(other.Path); continue; }
                        string otherKey = SessionState.KeyFor(otherTarget);
                        if (_settings.KeepHistory && !queue.RepeatFailed && _history.Exhausted(otherKey).Count > 0) { neverBatch.Add(other.Path); continue; }
                        // The cheap salt check first: it needs no hashcat call. A file that shares a salt may fit a later batch.
                        if (!batcher.CanAdd(otherTarget)) continue;
                        // A cached password finishes a file on its own (FoundInCache); it must not be part of a batch.
                        currentCached ??= await LookupPotfilePasswordAsync(target) is not null;
                        if (currentCached == true) break;
                        if (await LookupPotfilePasswordAsync(otherTarget) is not null) { neverBatch.Add(other.Path); continue; }
                        if (!batcher.TryAdd(otherTarget)) continue;
                        other.FileKey = otherKey;
                        other.Format = otherTarget.FormatName;
                        batch.Add((other, otherDet, otherTarget));
                    }
                    if (batch.Count > 1)
                    {
                        var batchTarget = batcher.BuildTarget(batch.Count);
                        _current = new Detection { FilePath = det.FilePath, TypeName = det.TypeName, Target = batchTarget };
                        Log(LogKind.Info, $"Batching {batch.Count} {target.FormatName} files together (mode {target.Modes[0]}): " +
                            string.Join(", ", batch.Select(b => Path.GetFileName(b.Item.Path))));

                        // Every file gets the run in the history under its own key (see RunAsync), finished below.
                        var members = batch.Select(b => (b.Target, b.Det.FilePath)).ToList();
                        var recorders = new HistoryRecorder?[batch.Count];
                        SessionResult batchResult;
                        bool batchThrew = false;
                        try { batchResult = await RunAsync(steps, null, FolderBadge(queue, batchTarget, scenarios), unattended: true, skipped: null, members, recorders); }
                        catch (OperationCanceledException) when (_folderStop || _closeConfirmed || _folderSkip is not null)
                        {
                            // Stopped or skipped while the attack was being set up.
                            batchResult = new SessionResult { Outcome = SessionOutcome.Stopped };
                        }
                        catch (Exception ex) when (ex is not OutOfMemoryException)
                        {
                            DebugLog.Error("Folder batch run: attack failed", ex);
                            batchResult = new SessionResult { Outcome = SessionOutcome.Error, Error = ex.Message };
                            batchThrew = true;
                        }

                        ChargeFolderClock();
                        string? batchSkip = TakeFolderSkip();
                        lastError = batchResult.Error;
                        // Which file the passwords belong to is known only from the password cache, one hash at a time.
                        var foundPasswords = new string?[batch.Count];
                        // Always asked, whatever the outcome says: when only some hashes crack, hashcat exits as exhausted and the session
                        // ends as NotFound with no passwords, yet the cracked hashes are in the cache. Skipped only when there is nothing to
                        // read (the window closes, or hashcat never started).
                        if (!_closeConfirmed && !(batchResult.Outcome == SessionOutcome.Error && _runStartFailed))
                            for (int bi = 0; bi < batch.Count; bi++) foundPasswords[bi] = await LookupPotfilePasswordAsync(batch[bi].Target);
                        var decision = FolderBatchReconciler.Reconcile(queue, batch.Select(b => b.Item).ToList(), batchResult, foundPasswords, batchSkip, _runStartFailed);
                        for (int bi = 0; bi < batch.Count; bi++)
                        {
                            if (foundPasswords[bi] is { } foundPassword) _folderPasswords[batch[bi].Item.Path] = foundPassword;
                            // A batch that could not run together is no run of its files: the current one runs again on its own and
                            // the others stay pending, so their rows would only repeat the batch's error. A found password is kept.
                            if (decision.Next == FolderBatchNext.RunAlone && foundPasswords[bi] is null) recorders[bi]?.Discard();
                            else recorders[bi]?.Finish(decision.MemberResults[bi]);
                        }
                        SaveFolderQueue(queue);

                        if (decision.Next == FolderBatchNext.Pause)
                        {
                            environmentError = true;
                            // The pause message names the file the run stays at: not the current one when the batch found its password.
                            if (item.State != FolderItemState.Pending && queue.Next() is { } stayAt) _folderCurrent = stayAt;
                            if (batchThrew) Log(LogKind.Error, "The attack failed: " + batchResult.Error);
                            break;
                        }
                        if (decision.Next == FolderBatchNext.Stop || _folderStop || _closeConfirmed) { stopped = true; break; }
                        if (decision.Next == FolderBatchNext.RunAlone)
                        {
                            string why = batchResult.Outcome == SessionOutcome.Error ? batchResult.Error ?? "error"
                                : batchResult.Outcome is SessionOutcome.Found or SessionOutcome.FoundInCache ? "the passwords could not be matched to the files"
                                : "unexpected result " + batchResult.Outcome;
                            Log(LogKind.Warning, $"Batch attack could not run together ({why}); running {Path.GetFileName(item.Path)} on its own.");
                            batchOffModes.Add(target.Modes[0]);   // it would fail the same way for the next files
                            _current = det;
                            SetRunning(true);
                        }
                        else
                        {
                            if (batchSkip is not null && item.State == FolderItemState.Skipped) SkipFolderItem(queue, item, batchSkip);
                            previousError = null;
                            SetRunning(true);
                            UpdateFolderStrip();
                            continue;
                        }
                    }
                }
                // On resume the saved steps run; only the skipped steps the interrupted attack did not include are skipped now.
                IReadOnlyList<(AttackSpec Step, ExhaustedStep Earlier)>? skippedNow = plan is null ? null
                    : resume ? FolderPlan.NotIn(plan.Skipped, saved!.Steps) : plan.Skipped;
                if (resume && plan is not null) LogRepeatPlan(plan with { Skipped = skippedNow! }, steps.Count);
                if (!resume && plan is not null)
                {
                    LogRepeatPlan(plan, steps.Count);
                    steps = plan.Kept.ToList();
                }
                SessionResult result;
                try { result = await RunAsync(resume ? saved!.Steps : steps, resume ? saved : null, FolderBadge(queue, target, scenarios), unattended: true, skipped: skippedNow); }
                catch (OperationCanceledException) when (_folderStop || _closeConfirmed)
                {
                    // Stopped by the user while the attack was being set up: the file stays pending.
                    ChargeFolderClock();
                    SaveFolderQueue(queue);
                    stopped = true;
                    break;
                }
                catch (OperationCanceledException) when (_folderSkip is not null)
                {
                    // Skipped (by the user or the time limit) while the attack was being set up.
                    ChargeFolderClock();
                    SkipFolderItem(queue, item, TakeFolderSkip()!);
                    previousError = null;
                    continue;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    // Single-file mode lets these reach the crash handler; a folder run pauses at the file instead.
                    DebugLog.Error("Folder run: attack failed", ex);
                    Log(LogKind.Error, "The attack failed: " + ex.Message);
                    lastError = ex.Message;
                    environmentError = _runStartFailed || FolderQueue.IsEnvironmentError(ex.Message);
                    failed = !environmentError;
                    SaveFolderQueue(queue);
                    break;
                }

                ChargeFolderClock();
                if (result.Passwords.Count > 0) _folderPasswords[item.Path] = result.Passwords[0];
                // Skip file or the time limit stopped the attack: the file is skipped and the run goes on. A found password
                // wins over the skip, and an attack that ended by itself meanwhile is recorded as it ended.
                string? skip = TakeFolderSkip();
                if (skip is not null && result.Outcome == SessionOutcome.Stopped && result.Passwords.Count == 0)
                {
                    SkipFolderItem(queue, item, skip);
                    previousError = null;
                    continue;
                }
                lastError = result.Error;
                // Environment errors and the same error on two files in a row (most likely the setup, not the files) keep
                // this file pending and pause the run; a found password is always recorded.
                var pause = queue.Record(item, result, previousError, _runStartFailed);
                environmentError = pause == FolderPause.Environment;
                repeated = pause == FolderPause.RepeatedError;
                previousError = result.Outcome == SessionOutcome.Error ? result.Error : null;
                SaveFolderQueue(queue);
                if (result.Outcome == SessionOutcome.Stopped && skip is null || _folderStop || _closeConfirmed) { stopped = true; break; }
                if (environmentError || repeated) break;
                SetRunning(true);
                UpdateFolderStrip();
            }
        }
        finally
        {
            if (power.Session is not null)
            {
                power.Session.Dispose();
                Log(LogKind.Info, "GPU power limit restored.");
            }
            timer.Stop();
            _folderActive = false;
            _folderStop = false;
            _folderSkip = null;
            _busyDialog = false;
            SetRunning(false);
            if (!_closeConfirmed) UpdateFolderStrip();
        }
        if (_closeConfirmed) return;
        SetDetails(true);
        var counts = queue.Counts();
        if (counts.Left == 0)
        {
            WriteFolderSummary(queue);
            try { File.Delete(FolderQueue.DefaultPath); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { DebugLog.Warn("Folder queue not deleted: " + ex.Message); }
        }
        else if (environmentError)
        {
            Line();
            Log(LogKind.Warning, $"Folder run paused: this error would stop every file. {Path.GetFileName(_folderCurrent?.Path)} stays in the queue " +
                                 "(open the same folder again to continue).");
            // Like single-file mode: no device or platform asks for the CPU runtime; hashcat not starting for hashcat.
            bool cpu = !_runStartFailed && (HashcatRunner.IsNoCpuDeviceError(lastError) || HashcatRunner.IsNoPlatformError(lastError));
            // The CPU runtime row exists only where RecoverKit can install it (Windows), as in single-file mode.
            if (!cpu) Dispatcher.UIThread.Post(() => _ = ShowDependenciesAsync(DepsTrigger.NeedHashcat));
            else if (CpuRuntime.IsSupportedPlatform) Dispatcher.UIThread.Post(() => _ = ShowDependenciesAsync(DepsTrigger.NeedCpu));
        }
        else if (repeated)
        {
            Line();
            Log(LogKind.Warning, "Folder run paused: the same error happened on two files in a row, so it is probably not about the files. " +
                                 "Fix it and open the folder again to continue.");
        }
        else if (failed)
        {
            Line();
            Log(LogKind.Warning, $"Folder run paused after an unexpected error. {Path.GetFileName(_folderCurrent?.Path)} stays in the queue " +
                                 "(open the same folder again to continue).");
        }
        else if (stopped)
        {
            Line();
            Log(LogKind.Warning, $"Folder run stopped with {counts.Left} file{(counts.Left == 1 ? "" : "s")} left. Open the same folder again to continue it.");
        }
    }

    /// <summary>The most files one batch attack covers.</summary>
    private const int MaxBatchFiles = 64;

    private async Task<string?> LookupPotfilePasswordAsync(HashTarget target)
    {
        if (_hashcat is null || _settings.DontUsePasswordCache || !File.Exists(_settings.PotfilePath)) return null;
        string tempHash = Path.Combine(Path.GetTempPath(), $"rk-batch-{Guid.NewGuid():N}.hash");
        try
        {
            await File.WriteAllTextAsync(tempHash, target.HashLines.Trim() + "\n");
            var found = await _hashcat.ShowAsync(target.Modes[0], tempHash, _settings.PotfilePath, target.VolumeCredentials);
            return found.Count > 0 ? found[0] : null;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            DebugLog.Warn("Batch potfile lookup failed: " + ex.Message);
            return null;
        }
        finally
        {
            try { if (File.Exists(tempHash)) File.Delete(tempHash); }
            catch (IOException) { }
        }
    }

    private static string? FolderBadge(FolderQueue queue, HashTarget target, IReadOnlyList<Scenario> scenarios)
    {
        if (queue.Choice == FolderPlan.Custom) return "Custom steps";
        var scenario = scenarios.FirstOrDefault(s => s.Name == queue.Choice)
                       ?? scenarios.FirstOrDefault(s => s.DefaultFor.Contains(target.FormatId)) ?? scenarios.FirstOrDefault();
        return scenario is null ? null : "Scenario: " + scenario.Name;
    }

    /// <summary>"Folder finished: ..." and one line per attacked file with its result.</summary>
    private void WriteFolderSummary(FolderQueue queue)
    {
        var (found, notFound, unlocked, errors, skipped, _, userSkipped) = queue.Counts();
        Line();
        Log(LogKind.Step, $"Folder finished: {found} found, {notFound} not found, {unlocked} unlocked, {errors} error{(errors == 1 ? "" : "s")}, " +
                          $"{userSkipped} skipped, {skipped} not protected or unreadable.");
        foreach (var item in queue.Items)
        {
            string name = "  " + Path.GetRelativePath(queue.Folder, item.Path) + ": ";
            switch (item.State)
            {
                case FolderItemState.Found:
                    Write(name + "found, password ", Palette.DimBrush);
                    var password = FolderPassword(item);
                    if (password is null) Line("(see the history)", Palette.DimBrush);
                    else
                    {
                        Write(password.Length == 0 ? "(empty)" : password, Palette.SuccessBrush, bold: true, log: false);
                        Line();
                    }
                    break;
                case FolderItemState.NotFound: Line(name + "not found", Palette.DimBrush); break;
                case FolderItemState.AlreadyTried: Line(name + "already tried", Palette.DimBrush); break;
                case FolderItemState.Unlocked:
                    Line(name + (item.Message is { Length: > 0 } copy ? "unlocked, decrypted copy: " + copy : "key recovered"), Palette.DimBrush);
                    break;
                case FolderItemState.Error: Line(name + "error, " + item.Message, Palette.ErrorBrush); break;
                case FolderItemState.Skipped: Line(name + "skipped, " + item.Message, Palette.WarningBrush); break;
            }
        }
    }

#if DEBUG
    /// <summary>Snapshot mode: the folder strip over a made-up running attack, then after a find.</summary>
    internal async Task DebugFolderStripAsync(FolderQueue queue, FolderItem current, Func<string, Task> save)
    {
        ShowDetectionInfo(Snapshots.FakeDetection());
        _folderQueue = queue;
        _folderCurrent = current;
        _folderActive = true;
        List<AttackSpec> steps =
        [
            new() { Kind = AttackKind.Dictionary, Rules = RulesPreset.AsIs, Label = "Passwords found earlier (2)" },
            new() { Kind = AttackKind.Dictionary, Rules = RulesPreset.AsIs },
            new() { Kind = AttackKind.BruteForce, Smalls = true, Digits = true, MinLength = 1, MaxLength = 6 },
        ];
        SetRunning(true);
        UpdateFolderStrip();
        BeginLive(steps, "Scenario: Fast formats");
        OnStepStarted(1, 3, steps[1].Describe());
        var t0 = DateTime.UtcNow.AddSeconds(-60);
        for (int i = 0; i <= 60; i++) _spark.Add(41_000 + Math.Sin(i / 5.0) * 900, t0.AddSeconds(i));
        _latest = DebugStatus(0.42, 41_800);
        OnUiTick();
        _progress.Snap(0.42);
        _ring.Snap(0.42);
        await save("running");
        _folderActive = false;
        SetRunning(false);
        current.State = FolderItemState.Found;
        UpdateFolderStrip();
        FinishLive(new SessionResult { Outcome = SessionOutcome.Found, Passwords = ["kaja2019"] });
        await save("stopped");
        _folderQueue = null;
        HideFolderStrip();
    }

    /// <summary>
    /// RECOVERKIT_FOLDER_TEST=&lt;folder&gt;: runs folder mode on the folder without any click and exits. A saved
    /// queue of the folder is continued. RECOVERKIT_FOLDER_WORDLIST (and RECOVERKIT_FOLDER_MASK) give custom steps,
    /// RECOVERKIT_FOLDER_CHOICE a scenario; RECOVERKIT_FOLDER_STOP_AT=&lt;file name&gt; with RECOVERKIT_FOLDER_STOP_AFTER=&lt;s&gt;
    /// presses Stop that long into that file; RECOVERKIT_FOLDER_SKIP_AT / RECOVERKIT_FOLDER_SKIP_AFTER press Skip file the
    /// same way; RECOVERKIT_FOLDER_LIMIT_SECONDS sets the per-file time limit of a new queue;
    /// RECOVERKIT_FOLDER_SHOTS=&lt;dir&gt; saves window images.
    /// </summary>
    internal async Task DebugFolderRunAsync(string folder)
    {
        string? shots = Environment.GetEnvironmentVariable("RECOVERKIT_FOLDER_SHOTS");
        string suffix = Environment.GetEnvironmentVariable("RECOVERKIT_FOLDER_SHOT_SUFFIX") ?? "";
        async Task Shot(Window w, string name)
        {
            if (shots is null) return;
            Directory.CreateDirectory(shots);
            await Snapshots.Save(w, Path.Combine(shots, name + suffix + ".png"));
        }
        void Say(string text) { Console.WriteLine("FOLDER-TEST: " + text); DebugLog.Info("FOLDER-TEST: " + text); }
        FolderQueue? queue = null;
        if (FolderQueue.Load(FolderQueue.DefaultPath) is { } saved && SameFolder(saved.Folder, folder) && saved.Counts().Left > 0)
        {
            Say($"continuing the saved queue, {saved.Counts().Left} file(s) left, position {saved.Position}");
            queue = saved;
        }
        if (queue is null)
        {
            queue = await Task.Run(() => FolderQueue.Scan(folder, p => FormatDetector.Detect(p), CancellationToken.None));
            string? wordlist = Environment.GetEnvironmentVariable("RECOVERKIT_FOLDER_WORDLIST");
            string? mask = Environment.GetEnvironmentVariable("RECOVERKIT_FOLDER_MASK");
            if (wordlist is { Length: > 0 } || mask is { Length: > 0 })
            {
                queue.Choice = FolderPlan.Custom;
                queue.CustomSteps = [];
                if (wordlist is { Length: > 0 })
                    queue.CustomSteps.Add(new AttackSpec { Kind = AttackKind.Dictionary, Rules = RulesPreset.AsIs, Dictionaries = [wordlist, null, null, null] });
                if (mask is { Length: > 0 })
                    queue.CustomSteps.Add(new AttackSpec { Kind = AttackKind.Mask, HashcatMask = mask });
            }
            else if (Environment.GetEnvironmentVariable("RECOVERKIT_FOLDER_CHOICE") is { Length: > 0 } choice) queue.Choice = choice;
            if (double.TryParse(Environment.GetEnvironmentVariable("RECOVERKIT_FOLDER_LIMIT_SECONDS"), out var limitSeconds) && limitSeconds > 0)
                queue.TimeLimit = TimeSpan.FromSeconds(limitSeconds);
            var setup = new FolderWindow(folder, _settings, LoadScenarios(), ChooseCustomStepsAsync, queue);
            setup.Show(this);
            await Shot(setup, "folder-setup");
            setup.Close();
        }
        string? stopAt = Environment.GetEnvironmentVariable("RECOVERKIT_FOLDER_STOP_AT");
        double stopAfter = double.TryParse(Environment.GetEnvironmentVariable("RECOVERKIT_FOLDER_STOP_AFTER"), out var s) ? s : 5;
        string? skipAt = Environment.GetEnvironmentVariable("RECOVERKIT_FOLDER_SKIP_AT");
        double skipAfter = double.TryParse(Environment.GetEnvironmentVariable("RECOVERKIT_FOLDER_SKIP_AFTER"), out var k) ? k : 5;
        DateTime? skipReached = null;
        var run = RunFolderAsync(queue);
        DateTime? reached = null;
        bool shot = false;
        while (!run.IsCompleted)
        {
            await Task.Delay(250);
            if (!shot && _cts is not null && _latest is not null) { shot = true; await Shot(this, "folder-running"); }
            if (stopAt is not null && _folderCurrent is { } cur && Path.GetFileName(cur.Path) == stopAt && _cts is not null)
            {
                reached ??= DateTime.UtcNow;
                if ((DateTime.UtcNow - reached.Value).TotalSeconds >= stopAfter)
                {
                    Say($"pressing Stop in {stopAt}");
                    await Shot(this, "folder-before-stop");
                    StopAttack();
                    stopAt = null;
                }
            }
            if (skipAt is not null && _folderCurrent is { } sk && Path.GetFileName(sk.Path) == skipAt && _cts is not null)
            {
                skipReached ??= DateTime.UtcNow;
                if ((DateTime.UtcNow - skipReached.Value).TotalSeconds >= skipAfter)
                {
                    Say($"pressing Skip file in {skipAt}");
                    if (_stripLimit.IsVisible) Say("strip: " + _stripLimit.Text);
                    SkipFolderFile("Skipped by user");
                    skipAt = null;
                }
            }
        }
        await run;
        await Shot(this, "folder-end");
        ShowFolderList();
        if (_folderList is { } list) { await Shot(list, "folder-list"); list.Close(); }
        foreach (var item in queue.Items)
            Say($"{Path.GetRelativePath(queue.Folder, item.Path)}: {item.State}{(item.Message is { } m ? " (" + m + ")" : "")}, elapsed {item.Elapsed.TotalSeconds:0.0} s");
        Say("queue file " + (File.Exists(FolderQueue.DefaultPath) ? "kept" : "deleted"));
    }
#endif
}
