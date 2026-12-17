namespace RecoverKit.Core.Folder;

/// <summary>What a folder run does after a batch attack was reconciled with the queue.</summary>
public enum FolderBatchNext
{
    /// <summary>At least one member was finished or skipped; go on with the next pending file.</summary>
    Continue,
    /// <summary>The attack was stopped; leave the run (the unfinished members stay pending).</summary>
    Stop,
    /// <summary>The batch gave no usable answer for the current file: attack it on its own and stop batching this mode.</summary>
    RunAlone,
    /// <summary>An error that would hit every file: pause the run at the current file.</summary>
    Pause,
}

/// <summary>
/// The decision for one batch. <see cref="MemberResults"/> is parallel to the batch: how the run ended for each member, for
/// its own history row.
/// </summary>
public sealed record FolderBatchDecision(FolderBatchNext Next, int Found, IReadOnlyList<SessionResult> MemberResults);

/// <summary>
/// Turns the outcome of one multi-hash attack over several files of a folder into the state of each file. A password found
/// for a member (looked up in the password cache by the caller) always finishes that member. Any outcome that does not
/// finish or skip at least one member falls back to attacking the current file on its own, so a run can never loop on the
/// same batch.
/// </summary>
public static class FolderBatchReconciler
{
    /// <summary>
    /// <paramref name="batch"/>: the files of the batch, the current one first. <paramref name="found"/>: parallel to it, the
    /// password the cache holds for each file's hash, or null. <paramref name="skipReason"/>: why the current file is skipped
    /// (Skip file), or null. <paramref name="startFailed"/>: hashcat could not be started at all.
    /// </summary>
    public static FolderBatchDecision Reconcile(FolderQueue queue, IReadOnlyList<FolderItem> batch, SessionResult result,
        IReadOnlyList<string?> found, string? skipReason, bool startFailed)
    {
        if (batch.Count == 0 || found.Count != batch.Count) throw new ArgumentException("The batch and its found passwords differ in length.");
        int first = queue.Items.IndexOf(batch[0]);
        var members = new SessionResult?[batch.Count];
        int foundCount = 0;
        for (int i = 0; i < batch.Count; i++)
        {
            if (found[i] is not { } password) continue;
            foundCount++;
            members[i] = new SessionResult { Outcome = SessionOutcome.Found, Passwords = [password] };
            queue.Complete(batch[i], members[i]!);
        }
        bool currentFound = found[0] is not null;

        FolderBatchNext next;
        SessionResult otherwise;   // for the members without a password
        switch (result.Outcome)
        {
            case SessionOutcome.NotFound:
                otherwise = new SessionResult { Outcome = SessionOutcome.NotFound };
                for (int i = 0; i < batch.Count; i++)
                    if (members[i] is null) queue.Complete(batch[i], otherwise);
                next = FolderBatchNext.Continue;
                break;
            case SessionOutcome.Found or SessionOutcome.FoundInCache:
                // The attack ended at the first find: the members without a password are attacked again, without the found ones.
                otherwise = new SessionResult
                {
                    Outcome = SessionOutcome.Stopped,
                    Error = "The batch ended when a password was found for another file; this file is attacked again.",
                };
                next = foundCount > 0 ? FolderBatchNext.Continue : FolderBatchNext.RunAlone;
                break;
            case SessionOutcome.Stopped:
                otherwise = new SessionResult { Outcome = SessionOutcome.Stopped };
                if (skipReason is not null)
                {
                    // Skip file gives up only the current file; the others go on in a new batch.
                    queue.Skip(batch[0], skipReason);
                    if (members[0] is null) members[0] = new SessionResult { Outcome = SessionOutcome.Stopped, Error = skipReason };
                    next = FolderBatchNext.Continue;
                }
                else next = FolderBatchNext.Stop;
                break;
            case SessionOutcome.Error:
                otherwise = new SessionResult { Outcome = SessionOutcome.Error, Error = result.Error };
                if (startFailed || FolderQueue.IsEnvironmentError(result.Error))
                {
                    // Without the batch's passwords, which may belong to any member.
                    if (!currentFound) queue.Record(batch[0], otherwise, previousError: null, startFailed);
                    next = FolderBatchNext.Pause;
                }
                else next = currentFound ? FolderBatchNext.Continue : FolderBatchNext.RunAlone;
                break;
            default:
                // KeyRecovered and anything else a batch is not meant to produce.
                otherwise = new SessionResult
                {
                    Outcome = SessionOutcome.Error,
                    Error = $"The batch attack ended with an unexpected result ({result.Outcome}).",
                };
                next = currentFound ? FolderBatchNext.Continue : FolderBatchNext.RunAlone;
                break;
        }
        for (int i = 0; i < members.Length; i++) members[i] ??= otherwise;

        FolderBatcher.AdvancePositionToNextPending(queue, first);
        // Nothing finished, skipped or found: running the same batch again would not get any further.
        if (next == FolderBatchNext.Continue && batch.All(b => b.State == FolderItemState.Pending)) next = FolderBatchNext.RunAlone;
        return new FolderBatchDecision(next, foundCount, members!);
    }
}
