using RecoverKit.Core;
using RecoverKit.Core.Folder;
using Xunit;

namespace RecoverKit.Tests;

public sealed class FolderBatchReconcilerTests
{
    private static FolderQueue Queue(int count = 4)
    {
        var q = new FolderQueue { Folder = "f" };
        for (int i = 0; i < count; i++) q.Items.Add(new FolderItem { Path = $"f{i}.rar", State = FolderItemState.Pending });
        return q;
    }

    private static string?[] None(int n) => new string?[n];

    private static FolderBatchDecision Run(FolderQueue q, int members, SessionResult result, string?[]? found = null, string? skip = null, bool startFailed = false)
        => FolderBatchReconciler.Reconcile(q, q.Items.Take(members).ToList(), result, found ?? None(members), skip, startFailed);

    private static FolderItemState[] States(FolderQueue q) => q.Items.Select(i => i.State).ToArray();

    [Fact]
    public void FoundForSomeMembersFinishesThemAndKeepsTheRestPending()
    {
        var q = Queue();
        var d = Run(q, 3, new SessionResult { Outcome = SessionOutcome.Found, Passwords = ["pw"] }, ["pw", null, null]);
        Assert.Equal(FolderBatchNext.Continue, d.Next);
        Assert.Equal(1, d.Found);
        Assert.Equal([FolderItemState.Found, FolderItemState.Pending, FolderItemState.Pending, FolderItemState.Pending], States(q));
        Assert.Equal(1, q.Position);
        Assert.Equal(SessionOutcome.Found, d.MemberResults[0].Outcome);
        Assert.Equal(["pw"], d.MemberResults[0].Passwords);
        // The others were not finished: their run is recorded as stopped, never as exhausted by the find.
        Assert.Equal(SessionOutcome.Stopped, d.MemberResults[1].Outcome);
    }

    [Fact]
    public void FoundForALaterMemberLeavesTheCurrentFilePendingAtItsPosition()
    {
        var q = Queue();
        var d = Run(q, 3, new SessionResult { Outcome = SessionOutcome.Found, Passwords = ["pw"] }, [null, "pw", null]);
        Assert.Equal(FolderBatchNext.Continue, d.Next);
        Assert.Equal([FolderItemState.Pending, FolderItemState.Found, FolderItemState.Pending, FolderItemState.Pending], States(q));
        Assert.Equal(0, q.Position);
        Assert.Same(q.Items[0], q.Next());
    }

    [Fact]
    public void NotFoundFinishesEveryMemberAndMovesPastThem()
    {
        var q = Queue();
        var d = Run(q, 3, new SessionResult { Outcome = SessionOutcome.NotFound });
        Assert.Equal(FolderBatchNext.Continue, d.Next);
        Assert.Equal([FolderItemState.NotFound, FolderItemState.NotFound, FolderItemState.NotFound, FolderItemState.Pending], States(q));
        Assert.Equal(3, q.Position);
        Assert.All(d.MemberResults, r => Assert.Equal(SessionOutcome.NotFound, r.Outcome));
    }

    [Fact]
    public void NotFoundStillRecordsAPasswordTheCacheHolds()
    {
        // hashcat exits as exhausted when only some of the batch's hashes crack, so the session ends as NotFound with no
        // passwords; the cracked members are known only from the password cache lookup.
        var q = Queue();
        var d = Run(q, 3, new SessionResult { Outcome = SessionOutcome.NotFound }, [null, "late", null]);
        Assert.Equal([FolderItemState.NotFound, FolderItemState.Found, FolderItemState.NotFound, FolderItemState.Pending], States(q));
        Assert.Equal(SessionOutcome.Found, d.MemberResults[1].Outcome);
    }

    [Fact]
    public void StoppedByTheUserStopsAndKeepsEveryMemberPending()
    {
        var q = Queue();
        var d = Run(q, 3, new SessionResult { Outcome = SessionOutcome.Stopped });
        Assert.Equal(FolderBatchNext.Stop, d.Next);
        Assert.All(q.Items.Take(3), i => Assert.Equal(FolderItemState.Pending, i.State));
        Assert.Equal(0, q.Position);
    }

    [Fact]
    public void StoppedWithPasswordsKeepsThemAndStops()
    {
        var q = Queue();
        var d = Run(q, 3, new SessionResult { Outcome = SessionOutcome.Stopped, Passwords = ["pw"] }, [null, "pw", null]);
        Assert.Equal(FolderBatchNext.Stop, d.Next);
        Assert.Equal([FolderItemState.Pending, FolderItemState.Found, FolderItemState.Pending, FolderItemState.Pending], States(q));
        Assert.Equal(0, q.Position);
    }

    [Fact]
    public void SkipFileSkipsOnlyTheCurrentMember()
    {
        var q = Queue();
        var d = Run(q, 3, new SessionResult { Outcome = SessionOutcome.Stopped }, skip: "Skipped by user");
        Assert.Equal(FolderBatchNext.Continue, d.Next);
        Assert.Equal([FolderItemState.Skipped, FolderItemState.Pending, FolderItemState.Pending, FolderItemState.Pending], States(q));
        Assert.Equal("Skipped by user", q.Items[0].Message);
        Assert.Equal(1, q.Position);
        Assert.Equal("Skipped by user", d.MemberResults[0].Error);
        Assert.Null(d.MemberResults[1].Error);
    }

    [Fact]
    public void SkipFileKeepsAPasswordFoundMeanwhile()
    {
        var q = Queue();
        var d = Run(q, 3, new SessionResult { Outcome = SessionOutcome.Stopped, Passwords = ["pw"] }, [null, "pw", null], skip: "Skipped by user");
        Assert.Equal(FolderBatchNext.Continue, d.Next);
        Assert.Equal([FolderItemState.Skipped, FolderItemState.Found, FolderItemState.Pending, FolderItemState.Pending], States(q));
        Assert.Equal(2, q.Position);
        // A skip never overwrites a found password of the current file.
        var q2 = Queue();
        Run(q2, 3, new SessionResult { Outcome = SessionOutcome.Stopped, Passwords = ["pw"] }, ["pw", null, null], skip: "Skipped by user");
        Assert.Equal(FolderItemState.Found, q2.Items[0].State);
    }

    [Fact]
    public void ABatchErrorThatIsNotAboutTheEnvironmentFallsBackToTheCurrentFile()
    {
        var q = Queue();
        var d = Run(q, 3, new SessionResult { Outcome = SessionOutcome.Error, Error = "This hash-mode plugin cannot crack multiple hashes with the same salt" });
        Assert.Equal(FolderBatchNext.RunAlone, d.Next);
        Assert.All(q.Items, i => Assert.Equal(FolderItemState.Pending, i.State));
        Assert.Equal(0, q.Position);
        Assert.All(d.MemberResults, r => Assert.Equal(SessionOutcome.Error, r.Outcome));
    }

    [Fact]
    public void ABatchErrorStillFinishesMembersTheCacheHolds()
    {
        var q = Queue();
        var d = Run(q, 3, new SessionResult { Outcome = SessionOutcome.Error, Error = "boom", Passwords = ["x"] }, [null, "x", null]);
        Assert.Equal(FolderBatchNext.RunAlone, d.Next);
        Assert.Equal([FolderItemState.Pending, FolderItemState.Found, FolderItemState.Pending, FolderItemState.Pending], States(q));
    }

    [Fact]
    public void AnEnvironmentErrorPausesAtTheCurrentFile()
    {
        var q = Queue();
        q.Position = 0;
        var d = Run(q, 3, new SessionResult { Outcome = SessionOutcome.Error, Error = "hashcat did not start within 30 s." }, startFailed: false);
        Assert.Equal(FolderBatchNext.Pause, d.Next);
        Assert.All(q.Items, i => Assert.Equal(FolderItemState.Pending, i.State));
        Assert.Equal(0, q.Position);

        var q2 = Queue();
        Assert.Equal(FolderBatchNext.Pause, Run(q2, 3, new SessionResult { Outcome = SessionOutcome.Error, Error = "access denied" }, startFailed: true).Next);
        Assert.All(q2.Items, i => Assert.Equal(FolderItemState.Pending, i.State));
    }

    [Theory]
    [InlineData(SessionOutcome.KeyRecovered)]
    [InlineData(SessionOutcome.Found)]
    [InlineData(SessionOutcome.FoundInCache)]
    public void AnOutcomeThatCannotBeMappedToFilesFallsBackInsteadOfLooping(SessionOutcome outcome)
    {
        var q = Queue();
        var d = Run(q, 3, new SessionResult { Outcome = outcome, Key = "0102030405", Passwords = outcome == SessionOutcome.KeyRecovered ? [] : ["pw"] });
        Assert.Equal(FolderBatchNext.RunAlone, d.Next);
        Assert.All(q.Items, i => Assert.Equal(FolderItemState.Pending, i.State));
    }

    [Fact]
    public void ARunIsNeverToldToContinueWithoutProgress()
    {
        // Whatever the outcome, Continue means a member finished or was skipped; otherwise the same batch would repeat forever.
        foreach (var outcome in Enum.GetValues<SessionOutcome>())
        {
            var q = Queue();
            var d = Run(q, 3, new SessionResult { Outcome = outcome }, skip: null);
            if (d.Next == FolderBatchNext.Continue) Assert.Contains(q.Items.Take(3), i => i.State != FolderItemState.Pending);
        }
    }

    [Fact]
    public void ReconcilingDoesNotMoveThePositionBackBeforeTheBatch()
    {
        var q = Queue(5);
        q.Items[0].State = FolderItemState.Pending;   // an earlier file, left pending behind the run
        q.Position = 2;
        FolderBatchReconciler.Reconcile(q, [q.Items[2], q.Items[3]], new SessionResult { Outcome = SessionOutcome.NotFound }, None(2), null, false);
        Assert.Equal(4, q.Position);
    }

    [Fact]
    public void MismatchedFoundListIsRejected()
    {
        var q = Queue();
        Assert.Throws<ArgumentException>(() => FolderBatchReconciler.Reconcile(q, q.Items.Take(2).ToList(), new SessionResult { Outcome = SessionOutcome.NotFound }, None(3), null, false));
    }
}
