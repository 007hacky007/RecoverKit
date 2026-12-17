using System.Numerics;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.Formats;
using RecoverKit.Core.Hashcat;

namespace RecoverKit.Core.History;

/// <summary>The events of a recovery run the history needs (implemented by <see cref="RecoverySession"/>).</summary>
public interface IRunEvents
{
    /// <summary>(step index, step count, description, estimated candidates).</summary>
    event Action<int, int, string, BigInteger>? StepStarted;
    /// <summary>(step index, description, reason).</summary>
    event Action<int, string, string>? StepSkipped;
    event Action<HashcatStatus>? Status;
    /// <summary>(user step index, user step): the engine itself ran the whole step to the end without a find.</summary>
    event Action<int, AttackSpec>? StepExhausted;
}

/// <summary>
/// Records one recovery run in the <see cref="HistoryStore"/>: the run when it starts, its steps at
/// every step boundary and the outcome at the end. A database error is logged once and recording
/// stops for the run; it never reaches the attack.
/// </summary>
public sealed class HistoryRecorder
{
    private readonly IRunEvents _events;
    private readonly HistoryStore _store;
    private readonly Func<DateTime> _clock;
    private readonly PlannerContext _context;
    private readonly string _fileKey;
    private readonly object _gate = new();
    private readonly List<HistoryStep> _steps = [];
    private long _runId;
    private bool _failed;
    private bool _finished;
    private DateTime _stepStarted;
    private bool _running;

    private HistoryRecorder(IRunEvents events, HistoryStore store, PlannerContext context, string fileKey, Func<DateTime> clock)
    {
        _events = events;
        _store = store;
        _context = context;
        _fileKey = fileKey;
        _clock = clock;
    }

    /// <summary>Starts recording a run of <paramref name="session"/>, or returns null when history is turned off.</summary>
    public static HistoryRecorder? Attach(RecoverySession session, Settings s, HistoryStore store, HashTarget target, string filePath,
        bool folderMode, IReadOnlyList<BackendDevice>? devices)
        => Attach(session, s, store, target, filePath, folderMode, devices, session.PlannerContext, () => DateTime.UtcNow);

    internal static HistoryRecorder? Attach(IRunEvents events, Settings s, HistoryStore store, HashTarget target, string filePath,
        bool folderMode, IReadOnlyList<BackendDevice>? devices, PlannerContext context, Func<DateTime> clock)
    {
        if (!s.KeepHistory) return null;
        var recorder = new HistoryRecorder(events, store, context, SessionState.KeyFor(target), clock);
        recorder.Safe(() =>
        {
            var run = new HistoryRun(0, recorder._fileKey, System.IO.Path.GetFileName(filePath), filePath, target.FormatName,
                clock(), null, null, null, folderMode, null, null, HistoryStore.SettingsSnapshot(s, devices), []);
            recorder._runId = store.BeginRun(run);
        });
        events.StepStarted += recorder.OnStepStarted;
        events.StepSkipped += recorder.OnStepSkipped;
        events.Status += recorder.OnStatus;
        events.StepExhausted += recorder.OnStepExhausted;
        return recorder;
    }

    /// <summary>
    /// Records a step the repeat check dropped before the run started, as a Skipped step (index -1: the session never
    /// numbered it). Call right after <see cref="Attach"/> and before the session starts.
    /// </summary>
    public void RecordSkipped(AttackSpec step, ExhaustedStep earlier)
    {
        lock (_gate)
        {
            if (_finished) return;
            _steps.Add(new HistoryStep(-1, step.Describe(), StepResult.Skipped, HistoryText.SkippedReason(earlier), 0, 0, 0, TimeSpan.Zero));
            Save();
        }
    }

    private void OnStepStarted(int index, int count, string description, BigInteger keyspace)
    {
        lock (_gate)
        {
            if (_finished) return;
            CloseRunning(StepResult.Exhausted);
            _stepStarted = _clock();
            _running = true;
            _steps.Add(new HistoryStep(index, description, StepResult.Running, null, 0, (double)keyspace, 0, TimeSpan.Zero));
            Save();
        }
    }

    private void OnStepSkipped(int index, string description, string reason)
    {
        lock (_gate)
        {
            if (_finished) return;
            CloseRunning(StepResult.Exhausted);
            _steps.Add(new HistoryStep(index, description, StepResult.Skipped, reason, 0, 0, 0, TimeSpan.Zero));
            Save();
        }
    }

    private void OnStepExhausted(int index, AttackSpec spec)
    {
        lock (_gate)
        {
            // No run row (BeginRun failed): an exhausted row would point at no run.
            if (_finished || _runId == 0 || !StepFingerprint.Eligible(spec)) return;
            DateTime at = _clock();
            Safe(() =>
            {
                string fingerprint = StepFingerprint.Of(spec, _context, _store.FileHash);
                if (fingerprint.Length > 0) _store.MarkExhausted(_runId, _fileKey, fingerprint, spec.Describe(), at);
            });
        }
    }

    private void OnStatus(HashcatStatus status)
    {
        lock (_gate)
        {
            if (_finished || !_running) return;
            var elapsed = _clock() - _stepStarted;
            long tested = Math.Max(0, status.ProgressDone - status.ResumedFrom);
            _steps[^1] = _steps[^1] with
            {
                Tested = tested,
                Duration = elapsed,
                AverageSpeed = elapsed > TimeSpan.Zero ? tested / elapsed.TotalSeconds : 0,
            };
        }
    }

    /// <summary>Closes the running step by the outcome and stores the outcome; stops listening to the session.</summary>
    public void Finish(SessionResult result)
    {
        Detach();
        lock (_gate)
        {
            if (_finished) return;
            _finished = true;
            if (result.Outcome == SessionOutcome.FoundInCache)
            {
                _steps.Clear();
                _running = false;
            }
            CloseRunning(result.Outcome switch
            {
                SessionOutcome.Found or SessionOutcome.KeyRecovered => StepResult.Found,
                SessionOutcome.Stopped => StepResult.Stopped,
                SessionOutcome.Error => StepResult.Error,
                _ => StepResult.Exhausted,
            });
            Save();
            DateTime ended = _clock();
            Safe(() => _store.EndRun(_runId, result.Outcome, result.Error, result.Passwords.FirstOrDefault(), result.Key, ended));
        }
    }

    /// <summary>
    /// Removes the run from the history with its steps and exhausted steps, as if it had never been recorded, and stops
    /// listening to the session. For a folder batch member that gave no answer and is attacked again later. Does nothing
    /// after <see cref="Finish"/>.
    /// </summary>
    public void Discard()
    {
        Detach();
        lock (_gate)
        {
            if (_finished) return;
            _finished = true;
            _running = false;
            _steps.Clear();
            long id = _runId;
            if (id != 0) Safe(() => _store.DeleteRun(id));
        }
    }

    private void Detach()
    {
        _events.StepStarted -= OnStepStarted;
        _events.StepSkipped -= OnStepSkipped;
        _events.Status -= OnStatus;
        _events.StepExhausted -= OnStepExhausted;
    }

    private void CloseRunning(StepResult result)
    {
        if (!_running) return;
        _running = false;
        var elapsed = _clock() - _stepStarted;
        var step = _steps[^1];
        _steps[^1] = step with
        {
            Result = result,
            Duration = elapsed,
            AverageSpeed = elapsed > TimeSpan.Zero ? step.Tested / elapsed.TotalSeconds : 0,
        };
    }

    private void Save()
    {
        var steps = _steps.ToArray();
        Safe(() => _store.SaveSteps(_runId, steps));
    }

    private void Safe(Action write)
    {
        if (_failed) return;
        try { write(); }
        // Any failure here (database, file system, missing native library, bad path) only costs the history.
        catch (Exception ex) when (ex is not (OutOfMemoryException or StackOverflowException or AccessViolationException))
        {
            _failed = true;
            DebugLog.Warn("Attack history is not recorded for this run: " + ex.Message);
        }
    }
}
