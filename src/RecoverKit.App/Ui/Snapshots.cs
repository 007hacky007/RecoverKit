#if DEBUG
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using RecoverKit.App.Views;
using RecoverKit.Core;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.Formats;
using RecoverKit.Core.Hashcat;

namespace RecoverKit.App.Ui;

/// <summary>
/// Debug builds only: RECOVERKIT_SNAPSHOTS=&lt;dir&gt; renders every window and wizard page to PNG
/// (client area, no OS frame) and exits. Used to check layouts without clicking through the app.
/// RECOVERKIT_SNAPSHOT_THEME=light|dark forces a theme; RECOVERKIT_SNAPSHOT_ONLY=main limits the run
/// to the main window and wizard/found dialog states.
/// </summary>
internal static class Snapshots
{
    public static string? Dir => Environment.GetEnvironmentVariable("RECOVERKIT_SNAPSHOTS");
    public static string? Theme => Environment.GetEnvironmentVariable("RECOVERKIT_SNAPSHOT_THEME");
    private static bool OnlyMain => Environment.GetEnvironmentVariable("RECOVERKIT_SNAPSHOT_ONLY") == "main";

    /// <summary>A Word document as the detector would report it, for the loaded-file states.</summary>
    internal static Detection FakeDetection()
    {
        var d = new Detection { FilePath = "/Users/example/Documents/Quarterly-report.docx", TypeName = "MS Office 2007 document" };
        d.Add("Application", "Microsoft Word");
        d.Target = new HashTarget
        {
            FormatId = "OF07", FormatName = "MS Office 2007 document", Protection = "AES-128, SHA-1, 50000 iterations", Modes = [9400],
            HashLines = "", Speed = SpeedClass.Slow, Utf16Password = true,
        };
        return d;
    }

    public static async Task RunAsync(MainWindow main, string dir)
    {
        Directory.CreateDirectory(dir);
        if (Environment.GetEnvironmentVariable("RECOVERKIT_SNAPSHOT_ONLY") == "wordlists")
        {
            await WordlistSnapshots.RunAsync(main, dir);
            Environment.Exit(0);
        }
        if (Environment.GetEnvironmentVariable("RECOVERKIT_SNAPSHOT_ONLY") == "folder")
        {
            await FolderSnapshotAsync(main, dir);
            Environment.Exit(0);
        }
        if (Environment.GetEnvironmentVariable("RECOVERKIT_SNAPSHOT_ONLY") == "history")
        {
            await HistorySnapshotAsync(main, dir);
            Environment.Exit(0);
        }
        main.Width = 700;
        main.Height = 600;
        await Task.Delay(2500);   // hashcat detection
        await Save(main, Path.Combine(dir, "main-empty.png"));
        main.DebugDrag(true, "Quarterly-report.docx");
        await Save(main, Path.Combine(dir, "main-drag.png"));
        main.DebugDrag(false, "");
        main.DebugShowDetection(FakeDetection());
        await Save(main, Path.Combine(dir, "main-loaded.png"));
        await main.DebugStatesAsync(async name => await Save(main, Path.Combine(dir, $"main-{name}.png")));
        if (Environment.GetEnvironmentVariable("RECOVERKIT_SNAPSHOT_REAL") is { Length: > 0 } real)
        {
            await main.DebugRealRunAsync(real,
            [
                new AttackSpec { Kind = AttackKind.Mask, HashcatMask = "?d?d?d?d?d?d?d" },
                new AttackSpec { Kind = AttackKind.BruteForce, Smalls = true, Digits = true, MinLength = 1, MaxLength = 4 },
            ], async name => await Save(main, Path.Combine(dir, $"main-{name}.png")));
            Environment.Exit(0);
        }

        var settings = Settings.Load();

        // Wizard attack cards with estimates (a made-up measured speed for the fake document).
        var wizSettings = Settings.Load();
        wizSettings.SpeedByMode[9400] = 41_800;
        var office = FakeDetection();
        var wctx = new PlannerContext { DataPath = wizSettings.DataPath, DefaultDictionary = wizSettings.DefaultDictionary };
        var owiz = new WizardWindow(office.Target!, office.FilePath, ScenarioParser.LoadDefault(), wizSettings, wctx);
        owiz.Show(main);
        owiz.DebugShow(1);
        await Task.Delay(1500);   // estimates are computed in the background
        await Save(owiz, Path.Combine(dir, "wizard-cards.png"));
        owiz.Close();
        var nospeed = Settings.Load();
        nospeed.SpeedByMode.Remove(9400);
        // "Measure speed" runs for real (without saving the settings) when hashcat is available.
        var tool = HashcatTool.Locate(nospeed.HashcatPath);
        owiz = new WizardWindow(office.Target!, office.FilePath, ScenarioParser.LoadDefault(), nospeed, wctx, tool, devices: main.DebugDevices) { DebugNoSave = true };
        owiz.Show(main);
        owiz.DebugShow(1);
        await Save(owiz, Path.Combine(dir, "wizard-cards-nospeed.png"));
        if (tool is not null)
        {
            var measuring = owiz.DebugMeasureAsync();
            await Task.Delay(2500);   // a few seconds into the measurement
            await Save(owiz, Path.Combine(dir, "wizard-measuring.png"));
            await Task.WhenAny(measuring, Task.Delay(TimeSpan.FromSeconds(120)));
            await Task.Delay(1500);   // estimates
            await Save(owiz, Path.Combine(dir, "wizard-measured.png"));
        }
        owiz.Close();

        var found = new PasswordFoundWindow(["kaja2019"], "Quarterly-report.docx", TimeSpan.FromSeconds(580), _ => Task.CompletedTask);
        found.Show(main);
        await Task.Delay(900);
        found.DebugFinish(toast: true);
        await Save(found, Path.Combine(dir, "found-dialog.png"));
        found.Close();
        found = new PasswordFoundWindow([""], "archive.zip", null, null);
        found.Show(main);
        found.DebugFinish(toast: false);
        await Save(found, Path.Combine(dir, "found-dialog-empty.png"));
        found.Close();

        if (!OnlyMain)
        {
            var target = new HashTarget
            {
                FormatId = "PDF6", FormatName = "Adobe PDF 2.0", Protection = "AES-256 (revision 6)", Modes = [10700], HashLines = "", MaxPasswordLength = 127,
            };
            var ctx = new PlannerContext { DataPath = settings.DataPath, DefaultDictionary = settings.DefaultDictionary };
            var wiz = new WizardWindow(target, "/Users/example/Documents/Report-2024.pdf", ScenarioParser.LoadDefault(), settings, ctx);
            wiz.Show(main);
            for (int i = 0; i < WizardWindow.DebugPageNames.Length; i++)
            {
                wiz.DebugShow(i);
                await Save(wiz, Path.Combine(dir, $"wizard-{WizardWindow.DebugPageNames[i]}.png"));
            }
            wiz.Close();
            for (int tab = 0; tab < 5; tab++)
            {
                var p = new PreferencesWindow(settings, null, [], tab);
                p.Show(main);
                await Save(p, Path.Combine(dir, $"prefs-{tab}.png"));
                p.Close();
            }
            foreach (var (name, w) in new (string, Window)[] { ("openas", new OpenAsWindow(settings)) })
            {
                w.Show(main);
                await Save(w, Path.Combine(dir, name + ".png"));
                w.Close();
            }
            var msg = Msg.Show(main, "An attack is running. Stop it and exit?\n(It can be continued later.)", "RecoverKit", MsgButtons.YesNo, MsgIcon.Question);
            await Task.Delay(800);
            var top = ((Avalonia.Controls.ApplicationLifetimes.IClassicDesktopStyleApplicationLifetime)Application.Current!.ApplicationLifetime!).Windows.Last();
            await Save(top, Path.Combine(dir, "msg.png"));
            top.Close();
            await msg;
        }
        Environment.Exit(0);
    }

    /// <summary>The history window with a few made-up runs, in a private database next to the snapshots.</summary>
    private static async Task HistorySnapshotAsync(MainWindow main, string dir)
    {
        string db = Path.Combine(dir, "history-preview.db");
        File.Delete(db);
        var store = new RecoverKit.Core.History.HistoryStore(db);
        var now = DateTime.UtcNow;
        const string settings = """{"Strategy":"GpuOnly","Workload":3,"OptimizedKernels":true,"HybridCpuGpu":true,"GpuPowerLimit":false,"Priority":"Normal","Devices":["Apple M2 Max"]}""";
        void Add(string path, string format, DateTime started, TimeSpan? took, SessionOutcome? outcome, string? password, string? error,
            params RecoverKit.Core.History.HistoryStep[] steps)
        {
            long id = store.BeginRun(new(0, "k-" + path, Path.GetFileName(path), path, format, started, null, null, null, false, null, null, settings, steps));
            if (took is { } t) store.EndRun(id, outcome!.Value, error, password, null, started + t);
        }
        static RecoverKit.Core.History.HistoryStep Step(int i, string d, RecoverKit.Core.History.StepResult r, long tested, double seconds, string? reason = null)
            => new(i, d, r, reason, tested, tested, seconds > 0 ? tested / seconds : 0, TimeSpan.FromSeconds(seconds));
        var S = RecoverKit.Core.History.StepResult.Found;
        var X = RecoverKit.Core.History.StepResult.Exhausted;
        Add("/Users/example/Archives/old-backup.zip", "ZIP AES-256", now.AddDays(-9), TimeSpan.FromSeconds(1), SessionOutcome.Error, null, "hashcat exited with code 255.");
        Add("/Users/example/Archives/backup.zip", "ZIP AES-256", now.AddDays(-2), TimeSpan.FromSeconds(11405), SessionOutcome.NotFound, null, null,
            Step(0, "Passwords found earlier (42)", X, 42, 0.2), Step(1, "Dictionary rockyou.txt", X, 14_344_391, 170), Step(2, "Brute force 1-7 characters", X, 830_000_000, 11_200));
        Add("/Users/example/Documents/Quarterly-report.docx", "MS Office 2007 document", now.AddDays(-1), TimeSpan.FromSeconds(600), SessionOutcome.Stopped, null, null,
            Step(0, "Dictionary rockyou.txt", RecoverKit.Core.History.StepResult.Stopped, 25_080_000, 600));
        Add("/Users/example/Documents/scan.pdf", "Adobe PDF 1.4 - 1.6 (Acrobat 5 - 8)", now.AddHours(-20), TimeSpan.FromSeconds(3), SessionOutcome.Found, "", null,
            Step(0, "Passwords found earlier (42)", S, 1, 0.1));
        Add("/Users/example/Documents/invoice.pdf", "PDF 1.7", now.AddHours(-5), TimeSpan.FromSeconds(134), SessionOutcome.Found, "Kaja1987", null,
            Step(0, "Passwords found earlier (42)", X, 42, 0.1), Step(1, "Dictionary rockyou.txt", S, 14_300_000, 130),
            Step(2, "Mask ?d?d?d?d", RecoverKit.Core.History.StepResult.Skipped, 0, 0, "Not needed"));
        Add("/Users/example/Downloads/photos.7z", "7-Zip", now.AddMinutes(-30), null, null, null, null,
            Step(0, "Dictionary rockyou.txt", RecoverKit.Core.History.StepResult.Running, 3_000_000, 60));
        var w = new HistoryWindow(store, null, _ => Task.CompletedTask);
        w.Show(main);
        await w.DebugLoadAsync();
        await Save(w, Path.Combine(dir, $"history-{Theme ?? "system"}.png"));
        w.DebugSelect(1);
        await Save(w, Path.Combine(dir, $"history-found-{Theme ?? "system"}.png"));
        w.DebugSelect(4);
        await Save(w, Path.Combine(dir, $"history-notfound-{Theme ?? "system"}.png"));
        w.Close();
    }

    /// <summary>The folder setup window, the read-only folder list and the main window's folder strip, with a made-up folder.</summary>
    private static async Task FolderSnapshotAsync(MainWindow main, string dir)
    {
        string theme = Theme ?? "system";
        RecoverKit.Core.Folder.FolderQueue Queue()
        {
            const string root = "/Users/example/Archives";
            var q = new RecoverKit.Core.Folder.FolderQueue { Folder = root };
            void Add(string name, string? format, RecoverKit.Core.Folder.FolderItemState state, string? message = null)
                => q.Items.Add(new() { Path = Path.Combine(root, name), Format = format, State = state, Message = message, FileKey = "k-" + name });
            Add("2023/invoice-march.pdf", "Adobe PDF 1.7", RecoverKit.Core.Folder.FolderItemState.Found);
            Add("2023/notes.txt", "Text file", RecoverKit.Core.Folder.FolderItemState.NotProtected, "The file is not password protected.");
            Add("backup.zip", "ZIP (WinZip AES-256)", RecoverKit.Core.Folder.FolderItemState.NotFound);
            Add("broken.7z", null, RecoverKit.Core.Folder.FolderItemState.Unreadable, "Cannot open file: The file is in use by another process.");
            Add("Quarterly-report.docx", "MS Office 2007 document", RecoverKit.Core.Folder.FolderItemState.Pending);
            Add("photos.7z", "7-Zip", RecoverKit.Core.Folder.FolderItemState.Pending);
            Add("scans/contract.pdf", "Adobe PDF 2.0", RecoverKit.Core.Folder.FolderItemState.Pending);
            Add("scans/old.xls", "MS Office 97-2003 document", RecoverKit.Core.Folder.FolderItemState.Error, "Unsupported encryption header.");
            return q;
        }
        var settings = Settings.Load();
        settings.DontUsePasswordCache = true;
        var setupQueue = Queue();
        foreach (var i in setupQueue.Items.Where(i => i.State != RecoverKit.Core.Folder.FolderItemState.NotProtected && i.State != RecoverKit.Core.Folder.FolderItemState.Unreadable))
            i.State = RecoverKit.Core.Folder.FolderItemState.Pending;
        var setup = new FolderWindow(setupQueue.Folder, settings, ScenarioParser.LoadDefault(), (_, _) => Task.FromResult<List<AttackSpec>?>(null), setupQueue);
        setup.Show(main);
        await Save(setup, Path.Combine(dir, $"folder-setup-{theme}.png"));
        setup.Close();

        var queue = Queue();
        var list = new FolderWindow(queue, _ => "Kaja1987") { CurrentPath = queue.Items[4].Path };
        list.Show(main);
        list.Refresh(queue.Items[4].Path);
        await Save(list, Path.Combine(dir, $"folder-list-{theme}.png"));
        list.Close();

        main.Width = 760;
        main.Height = 620;
        await Task.Delay(2500);   // hashcat detection
        await main.DebugFolderStripAsync(queue, queue.Items[4], async name => await Save(main, Path.Combine(dir, $"folder-main-{name}-{theme}.png")));
    }

    internal static async Task Save(Window w, string path)
    {
        await Task.Delay(700);
        await Dispatcher.UIThread.InvokeAsync(() => { }, DispatcherPriority.Render);
        var size = new PixelSize((int)(w.ClientSize.Width * 2), (int)(w.ClientSize.Height * 2));
        using var bmp = new RenderTargetBitmap(size, new Vector(192, 192));
        bmp.Render(w);
        bmp.Save(path, PngBitmapEncoderOptions.Default);
    }
}
#endif
