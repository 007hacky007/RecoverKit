using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Styling;
using RecoverKit.App.Ui;
using RecoverKit.Core;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.Folder;
using RecoverKit.Core.Formats;

namespace RecoverKit.App.Views;

/// <summary>
/// Folder mode: the setup window (scan, file list, attack choice, Start) or, with a queue and a password
/// lookup, the read-only list of a running or finished folder run.
/// </summary>
internal sealed class FolderWindow : Window
{
    private const string Columns = "2.2*,1.4*,1.6*";
    private const string CustomLabel = "Custom steps...";

    private readonly string _folder;
    private readonly bool _setup;
    private readonly Func<FolderItem, string?>? _password;
    private readonly Func<Window, string, Task<List<AttackSpec>?>>? _chooseCustom;
    private readonly ListBox _list = new();
    private readonly TextBlock _progress = L.Text("", dim: true, wrap: true);
    private readonly ProgressBar _bar = new() { IsIndeterminate = true, Height = 4, MinHeight = 4 };
    private readonly TextBlock _counts = L.Text("", dim: true, wrap: true);
    private readonly ComboBox _choice = new() { MinWidth = 300 };
    private readonly Button _chooseButton;
    private readonly TextBlock _customText = L.Text("", dim: true, wrap: true);
    private readonly TextBlock _warning = L.Text("", wrap: true);
    private readonly CheckBox _repeat = new() { Content = "Repeat attacks that already failed on this file", IsChecked = false, IsVisible = false };
    private readonly CheckBox _limit = new() { Content = "Give up on a file after", IsChecked = false, VerticalAlignment = VerticalAlignment.Center };
    private readonly NumericUpDown _limitHours = L.Number(0, 999, 0, 110);
    private readonly NumericUpDown _limitMinutes = L.Number(0, 59, 0, 110);
    private readonly Settings? _settings;
    private readonly Button? _start;
    private readonly CancellationTokenSource _scanCts = new();
    private FolderQueue? _queue;
    private List<AttackSpec>? _customSteps;
    private int _lastChoice;

    /// <summary>The queue to run, with the attack choice; null when the window was cancelled.</summary>
    public FolderQueue? Result { get; private set; }

    /// <summary>The file being attacked, shown as such in the read-only list.</summary>
    public string? CurrentPath { get; set; }

    /// <summary>Setup: scans <paramref name="folder"/> (or shows <paramref name="scanned"/>) and lets the user pick the attack.</summary>
    public FolderWindow(string folder, Settings settings, IReadOnlyList<Scenario> scenarios,
        Func<Window, string, Task<List<AttackSpec>?>> chooseCustom, FolderQueue? scanned = null)
        : this(folder, setup: true)
    {
        _chooseCustom = chooseCustom;
        _settings = settings;
        if (settings.FolderTimeLimitMinutes > 0)
        {
            _limit.IsChecked = true;
            _limitHours.Value = Math.Min(999, settings.FolderTimeLimitMinutes / 60);
            _limitMinutes.Value = settings.FolderTimeLimitMinutes % 60;
        }
        _choice.Items.Add(FolderPlan.Automatic);
        foreach (var s in scenarios) _choice.Items.Add(s.Name);
        _choice.Items.Add(CustomLabel);
        _choice.SelectedIndex = 0;
        _choice.SelectionChanged += (_, _) => _ = OnChoiceChangedAsync();

        if (settings.DontUsePasswordCache)
        {
            _warning.Text = settings.KeepHistory
                ? "Passwords found in one file are not tried on the others (password cache is off)."
                : "Found passwords are kept only in the folder results while RecoverKit is open.";
            _warning.IsVisible = true;
        }

        // Without the history no attack is known to have failed, so there is nothing to repeat.
        _repeat.IsVisible = settings.KeepHistory;

        _start!.IsEnabled = false;
        if (scanned is not null) Fill(scanned);
        else Opened += (_, _) => _ = ScanAsync();
        Closed += (_, _) => _scanCts.Cancel();
    }

    /// <summary>The read-only list of a folder run; <paramref name="password"/> gives a found file's password.</summary>
    public FolderWindow(FolderQueue queue, Func<FolderItem, string?> password) : this(queue.Folder, setup: false)
    {
        _password = password;
        Fill(queue);
    }

    private FolderWindow(string folder, bool setup)
    {
        _folder = folder;
        _setup = setup;
        Title = setup ? "Open Folder" : "Folder Results";
        Icon = Icons.AppIcon();
        Width = 760; Height = 560; MinWidth = 560; MinHeight = 400;
        CanMinimize = false; ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        _chooseButton = L.Button("Choose...", () => _ = ChooseCustomAsync(), 90);
        _chooseButton.IsVisible = false;

        var heading = L.Text(setup ? "Recover the files of a folder" : "Folder results", bold: true, size: 18);
        heading.Foreground = Palette.TitleBrush;
        var path = L.Text(folder, dim: true);
        path.TextTrimming = TextTrimming.CharacterEllipsis;
        ToolTip.SetTip(path, folder);

        var headers = L.Grid(Columns, columnSpacing: 8);
        headers.Margin = new Thickness(8, 6, 8, 4);
        string[] names = ["File", "Format", setup ? "State" : "Result"];
        for (int i = 0; i < names.Length; i++)
        {
            var t = L.Text(names[i], dim: true, size: 11);
            headers.Put(t, 0, i);
        }
        _list.Styles.Add(new Style(x => x.OfType<ListBoxItem>()) { Setters =
        {
            new Setter(ListBoxItem.HorizontalContentAlignmentProperty, HorizontalAlignment.Stretch),
            new Setter(ListBoxItem.PaddingProperty, new Thickness(4, 2)),
        } });
        _list.ItemTemplate = new FuncDataTemplate<FolderItem>((item, _) => item is null ? new TextBlock() : Row(item));
        var table = new Grid { RowDefinitions = new RowDefinitions("Auto,*") };
        table.Put(headers, 0, 0);
        table.Put(_list, 1, 0);
        var tableBox = new Border
        {
            BorderBrush = Palette.LineBrush, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(6),
            Background = Palette.PaneBrush, Child = table, ClipToBounds = true,
        };

        _warning.Foreground = Palette.WarningBrush;
        _warning.IsVisible = false;
        _customText.IsVisible = false;

        var body = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,Auto,*,Auto,Auto"), RowSpacing = 8, Margin = new Thickness(16, 12, 16, 12) };
        body.Put(heading, 0, 0);
        body.Put(path, 1, 0);
        body.Put(L.Column(4, _progress, _bar), 2, 0);
        body.Put(tableBox, 3, 0);
        body.Put(_counts, 4, 0);
        if (setup)
        {
            var label = L.Text("Attack:", bold: true);
            var choiceRow = L.Row(label, _choice, _chooseButton);
            Control Unit(string text) { var t = L.Text(text); t.VerticalAlignment = VerticalAlignment.Center; return t; }
            var limitRow = L.Row(_limit, _limitHours, Unit("h"), _limitMinutes, Unit("min"));
            body.Put(L.Column(6, choiceRow, _customText, _repeat, limitRow, _warning), 5, 0);
        }
        body.RowDefinitions[3].MinHeight = 160;

        Control[] buttons;
        if (setup)
        {
            _start = L.Button("Start", StartRun, 90, isDefault: true);
            var cancel = L.Button("Cancel", Close, 90, isCancel: true);
            buttons = OperatingSystem.IsMacOS() ? [cancel, _start] : [_start, cancel];
        }
        else buttons = [L.Button("Close", Close, 90, isCancel: true)];
        var footer = L.Footer(buttons);

        var root = new DockPanel();
        DockPanel.SetDock(footer, Dock.Bottom);
        root.Children.Add(footer);
        root.Children.Add(body);
        Content = root;
    }

    private async Task ScanAsync()
    {
        _progress.Text = "Looking for files...";
        var progress = new Progress<(int Done, int Total)>(p =>
        {
            if (_scanCts.IsCancellationRequested) return;
            _progress.Text = p.Done < p.Total ? $"Checking {p.Done + 1} of {p.Total} files..." : "";
            if (p.Total > 0) { _bar.IsIndeterminate = false; _bar.Maximum = p.Total; _bar.Value = p.Done; }
        });
        var token = _scanCts.Token;
        FolderQueue queue;
        try { queue = await Task.Run(() => FolderQueue.Scan(_folder, path => FormatDetector.Detect(path), token, progress), token); }
        catch (OperationCanceledException) { return; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentException)
        {
            DebugLog.Warn("Folder scan failed: " + ex.Message);
            _bar.IsVisible = false;
            _progress.Text = "The folder cannot be read: " + ex.Message;
            _progress.Foreground = Palette.ErrorBrush;
            return;
        }
        if (token.IsCancellationRequested) return;
        Fill(queue);
    }

    /// <summary>Shows the files of <paramref name="queue"/>.</summary>
    private void Fill(FolderQueue queue)
    {
        _queue = queue;
        _bar.IsVisible = false;
        _progress.IsVisible = false;
        Refresh();
    }

    /// <summary>Redraws the rows and counts (the read-only list after a file finished).</summary>
    public void Refresh(string? currentPath = null)
    {
        if (_queue is null) return;
        if (!_setup) CurrentPath = currentPath;
        _list.ItemsSource = null;
        _list.ItemsSource = _queue.Items.ToList();
        var (found, notFound, unlocked, errors, skipped, left, userSkipped) = _queue.Counts();
        if (_setup)
        {
            int notProtected = _queue.Items.Count(i => i.State == FolderItemState.NotProtected);
            int unreadable = _queue.Items.Count(i => i.State == FolderItemState.Unreadable);
            _counts.Text = _queue.Items.Count == 0 ? "The folder has no files."
                : $"{Plural(left, "file")} to attack, {notProtected} not protected, {unreadable} unreadable.";
            _start!.IsEnabled = left > 0;
        }
        else
            _counts.Text = $"{found} found, {notFound} not found, {unlocked} unlocked, {Plural(errors, "error")}, {userSkipped} skipped, {skipped} not protected or unreadable, {left} left.";
    }

    private static string Plural(int n, string word) => $"{n} {word}{(n == 1 ? "" : "s")}";

    private Control Row(FolderItem item)
    {
        var row = L.Grid(Columns, columnSpacing: 8);
        row.Margin = new Thickness(4, 4);
        TextBlock Cell(string text, int column, bool dim = false)
        {
            var t = L.Text(text, dim: dim);
            t.TextTrimming = TextTrimming.CharacterEllipsis;
            row.Put(t, 0, column);
            return t;
        }
        string relative = Path.GetRelativePath(_folder, item.Path);
        ToolTip.SetTip(Cell(relative, 0), item.Path);
        if (item.Format is { } format) ToolTip.SetTip(Cell(format, 1, dim: true), format);

        string? password = item.State == FolderItemState.Found ? _password?.Invoke(item) : null;
        string stateText = StateText(item, item.Path == CurrentPath && !_setup, password);
        if (password is { Length: > 0 })
        {
            var pw = new SelectableTextBlock
            {
                Text = stateText,
                Foreground = StateBrush(item.State),
                FontFamily = Ui.Styles.Mono,
                TextTrimming = TextTrimming.CharacterEllipsis,
                VerticalAlignment = VerticalAlignment.Center,
            };
            if (item.Message is { Length: > 0 } m) ToolTip.SetTip(pw, m);
            var copy = L.Button("Copy", () => { }, 56);
            copy.Padding = new Thickness(6, 2);
            copy.FontSize = 11;
            copy.VerticalAlignment = VerticalAlignment.Center;
            copy.Click += async (_, _) => await CopyAsync(copy, password);
            var cell = new DockPanel { LastChildFill = true };
            DockPanel.SetDock(copy, Dock.Right);
            copy.Margin = new Thickness(6, 0, 0, 0);
            cell.Children.Add(copy);
            cell.Children.Add(pw);
            row.Put(cell, 0, 2);
        }
        else
        {
            var state = Cell(stateText, 2);
            state.Foreground = StateBrush(item.State);
            if (password is not null)
            {
                state.FontFamily = Ui.Styles.Mono;
                if (password.Length == 0) state.FontStyle = FontStyle.Italic;
            }
            if (item.Message is { Length: > 0 } message) ToolTip.SetTip(state, message);
        }
        return row;
    }

    private async Task CopyAsync(Button button, string text)
    {
        if (Clipboard is not { } clipboard) return;
        try { await Avalonia.Input.Platform.ClipboardExtensions.SetTextAsync(clipboard, text); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            DebugLog.Warn("Clipboard: " + ex.Message);
            return;
        }
        button.Content = "Copied";
        await Task.Delay(1500);
        button.Content = "Copy";
    }

    /// <summary>What the list shows for a file; a found file's password when it is known.</summary>
    internal static string StateText(FolderItem item, bool current = false, string? password = null) => item.State switch
    {
        FolderItemState.Pending => current ? "attacking now" : "will attack",
        FolderItemState.Found => password is null ? "found" : password.Length == 0 ? "(empty password)" : password,
        FolderItemState.NotFound => "not found",
        FolderItemState.AlreadyTried => "already tried",
        FolderItemState.Unlocked => "unlocked (decrypted copy)",
        FolderItemState.Error => "error: " + item.Message,
        FolderItemState.NotProtected => "not protected",
        FolderItemState.Skipped => item.Message is { Length: > 0 } reason ? "skipped: " + reason : "skipped",
        _ => item.Message is { Length: > 0 } m ? "unreadable: " + m : "unreadable",
    };

    private static IBrush StateBrush(FolderItemState state) => state switch
    {
        FolderItemState.Found or FolderItemState.Unlocked => Palette.SuccessBrush,
        FolderItemState.NotFound or FolderItemState.AlreadyTried or FolderItemState.Error => Palette.ErrorBrush,
        FolderItemState.Pending => Palette.ForegroundBrush,
        FolderItemState.Skipped => Palette.WarningBrush,
        _ => Palette.DimBrush,
    };

    private async Task OnChoiceChangedAsync()
    {
        bool custom = _choice.SelectedItem as string == CustomLabel;
        _chooseButton.IsVisible = custom;
        if (custom && _customSteps is null && !await ChooseCustomAsync())
        {
            _choice.SelectedIndex = _lastChoice;
            return;
        }
        _customText.IsVisible = custom && _customSteps is not null;
        _lastChoice = _choice.SelectedIndex;
    }

    /// <summary>Opens the wizard on the first file to attack; true when it returned steps.</summary>
    private async Task<bool> ChooseCustomAsync()
    {
        if (_queue?.Items.FirstOrDefault(i => i.State == FolderItemState.Pending) is not { } first || _chooseCustom is null) return false;
        var steps = await _chooseCustom(this, first.Path);
        if (steps is null || steps.Count == 0) return _customSteps is not null;
        _customSteps = steps;
        bool formatSpecific = steps.Any(s => s.Kind is AttackKind.KeySearch or AttackKind.StayZip);
        _customText.Text = $"{Plural(steps.Count, "step")}: " + string.Join(", ", steps.Select(MainWindow.ChipLabel))
            + (formatSpecific ? ". Key search and Stay steps are skipped in folder mode." : ".");
        _customText.IsVisible = true;
        return true;
    }

    private async void StartRun()
    {
        if (_queue is null || _queue.Counts().Left == 0) return;
        int limitMinutes = _limitHours.IntValue() * 60 + _limitMinutes.IntValue();
        if (_limit.IsChecked == true && limitMinutes == 0)
        {
            await Msg.Warn(this, "Enter the hours or minutes after which a file is given up, or untick the time limit.");
            return;
        }
        if (_choice.SelectedItem as string == CustomLabel)
        {
            if (_customSteps is null) return;
            _queue.Choice = FolderPlan.Custom;
            _queue.CustomSteps = _customSteps;
        }
        else
        {
            _queue.Choice = _choice.SelectedItem as string ?? FolderPlan.Automatic;
            _queue.CustomSteps = null;
        }
        _queue.RepeatFailed = _repeat.IsVisible && _repeat.IsChecked == true;
        _queue.TimeLimit = _limit.IsChecked == true ? TimeSpan.FromMinutes(limitMinutes) : null;
        if (_settings is not null)
        {
            _settings.FolderTimeLimitMinutes = _limit.IsChecked == true ? limitMinutes : 0;
            _settings.Save();
        }
        Result = _queue;
        Close();
    }
}
