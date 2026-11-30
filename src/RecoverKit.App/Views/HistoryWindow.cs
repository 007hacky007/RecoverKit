using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.Threading;
using RecoverKit.App.Ui;
using RecoverKit.Core;
using RecoverKit.Core.History;

namespace RecoverKit.App.Views;

/// <summary>Tools > History: every recorded attack run, newest first, with the details of the selected one.</summary>
internal sealed class HistoryWindow : Window
{
    private enum Column { Date, File, Format, Result, Duration, Speed }

    private const string Columns = "128,2*,1*,1.4*,76,96";

    private readonly HistoryStore _store;
    private readonly string? _fileKey;
    private readonly Func<string, Task>? _openFile;
    private readonly TextBox _search = new() { PlaceholderText = "Search: file name or path", Width = 260 };
    private readonly ListBox _list = new();
    private readonly StackPanel _details = new() { Spacing = 4 };
    private readonly TextBlock _count = L.Text("", dim: true);
    private readonly TextBlock _error = L.Text("", wrap: true);
    private readonly Button _reveal, _open, _delete;
    private IReadOnlyList<HistoryRun> _runs = [];
    private Column _sort = Column.Date;
    private bool _descending = true;
    private int _generation;

    /// <summary>True while an attack runs or a dialog is open in the main window (the file cannot be opened then).</summary>
    public Func<bool>? IsBusy { get; init; }

    public HistoryWindow(HistoryStore store, string? fileKey, Func<string, Task>? openFile)
    {
        _store = store;
        _fileKey = fileKey;
        _openFile = openFile;
        Title = fileKey is null ? "History" : "History of this file";
        Icon = Icons.AppIcon();
        Width = 940; Height = 640; MinWidth = 760; MinHeight = 460;
        CanMinimize = false; ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;

        var heading = L.Text(Title, bold: true, size: 18);
        heading.Foreground = Palette.TitleBrush;
        var top = L.Grid("*,Auto");
        top.Put(heading, 0, 0);
        top.Put(_search, 0, 1);
        _search.TextChanged += (_, _) => _ = ReloadAsync();

        var headers = L.Grid(Columns, columnSpacing: 8);
        headers.Margin = new Thickness(4, 0, 4, 2);
        string[] names = ["Date", "File", "Format", "Result", "Duration", "Avg speed"];
        for (int i = 0; i < names.Length; i++)
        {
            var column = (Column)i;
            var button = L.Button(names[i], () => SortBy(column), 0);
            button.Padding = new Thickness(4, 5); button.FontSize = 11; button.Classes.Add("tool");
            button.HorizontalAlignment = HorizontalAlignment.Stretch;
            button.HorizontalContentAlignment = HorizontalAlignment.Left;
            headers.Put(button, 0, i);
        }
        _list.Styles.Add(new Style(x => x.OfType<ListBoxItem>()) { Setters =
        {
            new Setter(ListBoxItem.HorizontalContentAlignmentProperty, HorizontalAlignment.Stretch),
            new Setter(ListBoxItem.PaddingProperty, new Thickness(4, 2)),
        } });
        _list.ItemTemplate = new FuncDataTemplate<HistoryRun>((run, _) => run is null ? new TextBlock() : RunRow(run));
        _list.SelectionChanged += (_, _) => ShowDetails(_list.SelectedItem as HistoryRun);

        _error.Foreground = Palette.ErrorBrush;
        _error.IsVisible = false;
        var table = new Grid { RowDefinitions = new RowDefinitions("Auto,*") };
        table.Put(headers, 0, 0);
        table.Put(_list, 1, 0);
        var tableBox = new Border
        {
            BorderBrush = Palette.LineBrush, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(6),
            Background = Palette.PaneBrush, Padding = new Thickness(0, 4, 0, 0), Child = table, ClipToBounds = true,
        };
        var detailsBox = new Border
        {
            BorderBrush = Palette.LineBrush, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(6),
            Background = Palette.PaneBrush, Padding = new Thickness(12, 10), Child = new ScrollViewer { Content = _details },
        };

        _reveal = L.Button("Show in folder", () => { if (Selected is { } r) Platform.Reveal(r.FilePath); }, 110);
        _open = L.Button("Open file", () => _ = OpenSelectedAsync(), 90);
        _delete = L.Button("Delete run", () => _ = DeleteSelectedAsync(), 90);
        var footerLeft = L.Row(_reveal, _open, _delete);
        var footerGrid = L.Grid("Auto,*,Auto");
        footerGrid.Put(footerLeft, 0, 0);
        footerGrid.Put(_count, 0, 1).Margin = new Thickness(8, 0);
        footerGrid.Put(L.Button("Close", Close, isCancel: true), 0, 2);
        var footer = new Border
        {
            Padding = new Thickness(16, 12), Background = Palette.BandBrush, BorderBrush = Palette.LineBrush, BorderThickness = new Thickness(0, 1, 0, 0),
            Child = footerGrid,
        };

        var body = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,3*,Auto,2*"), RowSpacing = 8, Margin = new Thickness(16, 12, 16, 12) };
        body.Put(top, 0, 0);
        body.Put(_error, 1, 0);
        body.Put(tableBox, 2, 0);
        body.Put(L.Text("Details", bold: true), 3, 0);
        body.Put(detailsBox, 4, 0);
        body.RowDefinitions[2].MinHeight = 140;
        body.RowDefinitions[4].MinHeight = 120;

        var root = new DockPanel();
        DockPanel.SetDock(footer, Dock.Bottom);
        root.Children.Add(footer);
        root.Children.Add(body);
        Content = root;

        ShowDetails(null);
        Opened += (_, _) => { _ = ReloadAsync(); _search.Focus(); };
        Activated += (_, _) => UpdateButtons();
    }

    private HistoryRun? Selected => _list.SelectedItem as HistoryRun;

    /// <summary>The colour of the Result column (theme brushes, so both themes stay readable).</summary>
    public static IBrush ResultBrush(HistoryRun r)
    {
        if (r.EndedUtc is null || r.Outcome is null) return Palette.DimBrush;
        return r.Outcome.Value switch
        {
            SessionOutcome.Found or SessionOutcome.FoundInCache or SessionOutcome.KeyRecovered => Palette.SuccessBrush,
            SessionOutcome.NotFound => Palette.ErrorBrush,
            SessionOutcome.Stopped => Palette.WarningBrush,
            _ => Palette.DimBrush,
        };
    }

    private static string Date(DateTime utc) => utc.ToLocalTime().ToString("g");

    private static string Duration(TimeSpan d) => d < TimeSpan.Zero ? "" : $"{(int)d.TotalHours}:{d.Minutes:00}:{d.Seconds:00}";

    private Control RunRow(HistoryRun run)
    {
        var row = L.Grid(Columns, columnSpacing: 8);
        row.Margin = new Thickness(4, 5);
        TextBlock Cell(string text, int column, bool dim = false)
        {
            var t = L.Text(text, dim: dim);
            t.TextTrimming = TextTrimming.CharacterEllipsis;
            row.Put(t, 0, column);
            return t;
        }
        Cell(Date(run.StartedUtc), 0, dim: true).FontFeatures = Ui.Styles.TabularDigits;
        ToolTip.SetTip(Cell(run.FileName, 1), run.FilePath);
        ToolTip.SetTip(Cell(run.Format, 2, dim: true), run.Format);
        var result = Cell(HistoryText.ResultText(run), 3);
        result.Foreground = ResultBrush(run);
        if (run.Outcome is SessionOutcome.Found or SessionOutcome.FoundInCache && run.Password is not null)
        {
            result.FontFamily = Ui.Styles.Mono;
            if (run.Password.Length == 0) result.FontStyle = FontStyle.Italic;
        }
        Cell(Duration(run.Duration), 4).FontFeatures = Ui.Styles.TabularDigits;
        Cell(Fmt.Speed(run.AverageSpeed), 5, dim: true);
        return row;
    }

    private void SortBy(Column column)
    {
        _descending = _sort == column ? !_descending : column is Column.Date or Column.Duration or Column.Speed;
        _sort = column;
        Fill(Selected?.Id);
    }

    private async Task ReloadAsync(long? select = null)
    {
        int generation = ++_generation;
        string search = _search.Text?.Trim() ?? "";
        IReadOnlyList<HistoryRun> runs;
        try { runs = await Task.Run(() => _store.Runs(search, _fileKey)); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (generation != _generation) return;
            DebugLog.Warn("Could not read the attack history: " + ex.Message);
            _error.Text = "Could not read the history: " + ex.Message;
            _error.IsVisible = true;
            _runs = [];
            Fill(null);
            return;
        }
        if (generation != _generation) return;
        _error.IsVisible = false;
        _runs = runs;
        Fill(select ?? Selected?.Id);
    }

    private void Fill(long? select)
    {
        IEnumerable<HistoryRun> sorted = _sort switch
        {
            Column.File => _runs.OrderBy(r => r.FileName, StringComparer.CurrentCultureIgnoreCase),
            Column.Format => _runs.OrderBy(r => r.Format, StringComparer.CurrentCultureIgnoreCase),
            Column.Result => _runs.OrderBy(r => HistoryText.ResultText(r), StringComparer.CurrentCultureIgnoreCase),
            Column.Duration => _runs.OrderBy(r => r.Duration),
            Column.Speed => _runs.OrderBy(r => r.AverageSpeed),
            _ => _runs.OrderBy(r => r.StartedUtc),
        };
        if (_descending) sorted = sorted.Reverse();
        var list = sorted.ToList();
        _list.ItemsSource = list;
        _list.SelectedItem = list.FirstOrDefault(r => r.Id == select) ?? list.FirstOrDefault();
        _count.Text = list.Count == 1 ? "1 run" : $"{list.Count} runs";
        ShowDetails(Selected);
    }

    private void ShowDetails(HistoryRun? run)
    {
        _details.Children.Clear();
        UpdateButtons();
        if (run is null)
        {
            _details.Children.Add(L.Text(_runs.Count == 0 ? "No attacks recorded yet." : "Select a run to see its details.", dim: true));
            return;
        }
        void Pair(string label, string value, IBrush? color = null)
        {
            var row = L.Grid("Auto,*");
            row.Put(L.Text(label, dim: true), 0, 0);
            var v = new SelectableTextBlock { Text = value, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center };
            if (color is not null) v.Foreground = color;
            row.Put(v, 0, 1);
            _details.Children.Add(row);
        }
        Pair("File:", run.FilePath);
        string started = Date(run.StartedUtc) + (run.FolderMode ? ", folder mode" : "");
        Pair("Started:", started);
        if (HistoryText.SettingsLine(run.SettingsJson) is { Length: > 0 } settings) Pair("Settings:", settings);
        if (run.Error is { Length: > 0 } error) Pair("Error:", error, Palette.ErrorBrush);

        if (run.Steps.Count > 0)
        {
            var steps = L.Grid("Auto,*,Auto,Auto,Auto", rowSpacing: 3, columnSpacing: 14);
            steps.Margin = new Thickness(0, 4);
            for (int i = 0; i < run.Steps.Count; i++)
            {
                var s = run.Steps[i];
                steps.Put(L.Text($"{i + 1}.", dim: true), i, 0);
                var description = L.Text(s.Description);
                description.TextTrimming = TextTrimming.CharacterEllipsis;
                ToolTip.SetTip(description, s.Description);
                steps.Put(description, i, 1);
                var tested = L.Text(s.Result == StepResult.Skipped ? "" : Fmt.Count(s.Tested) + " tested");
                tested.HorizontalAlignment = HorizontalAlignment.Right;
                tested.FontFeatures = Ui.Styles.TabularDigits;
                steps.Put(tested, i, 2);
                var speed = L.Text(s.Result == StepResult.Skipped ? "" : Fmt.Speed(s.AverageSpeed), dim: true);
                speed.HorizontalAlignment = HorizontalAlignment.Right;
                steps.Put(speed, i, 3);
                var (text, brush) = StepText(s, run);
                var result = L.Text(text);
                result.Foreground = brush;
                if (s.Reason is { Length: > 0 } reason) ToolTip.SetTip(result, reason);
                steps.Put(result, i, 4);
            }
            _details.Children.Add(steps);
        }
        else _details.Children.Add(L.Text("No attack steps were recorded.", dim: true));

        if (run.Outcome is SessionOutcome.Found or SessionOutcome.FoundInCache && run.Password is { } password)
        {
            var value = new SelectableTextBlock
            {
                Text = password.Length == 0 ? "(empty)" : password, FontFamily = Ui.Styles.Mono, FontWeight = FontWeight.SemiBold,
                Foreground = Palette.SuccessBrush, VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap,
                FontStyle = password.Length == 0 ? FontStyle.Italic : FontStyle.Normal,
            };
            var copy = L.Button("Copy", () => { }, 64);
            copy.IsEnabled = password.Length > 0;
            copy.Click += async (_, _) => await CopyAsync(copy, password);
            var row = L.Grid("Auto,Auto,Auto");
            row.Put(L.Text("Password:", dim: true), 0, 0);
            row.Put(value, 0, 1);
            row.Put(copy, 0, 2);
            _details.Children.Add(row);
        }
        if (run.Outcome == SessionOutcome.KeyRecovered && run.Key is { Length: > 0 } key) Pair("Key:", key, Palette.SuccessBrush);
    }

    private static (string Text, IBrush Brush) StepText(HistoryStep s, HistoryRun run) => s.Result switch
    {
        StepResult.Found => ("found", Palette.SuccessBrush),
        StepResult.Exhausted => ("not found", Palette.ErrorBrush),
        StepResult.Stopped => ("stopped", Palette.WarningBrush),
        StepResult.Error => ("error", Palette.DimBrush),
        StepResult.Skipped => ("skipped" + (s.Reason is { Length: > 0 } r ? ": " + r : ""), Palette.DimBrush),
        _ => (run.EndedUtc is null ? "interrupted" : "running", Palette.DimBrush),
    };

    private async Task CopyAsync(Button button, string text)
    {
        if (Clipboard is not { } clipboard) return;
        try { await Avalonia.Input.Platform.ClipboardExtensions.SetTextAsync(clipboard, text); }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.ExternalException)
        {
            DebugLog.Warn("Clipboard: " + ex.Message);
            return;
        }
        button.Content = "Copied";
        await Task.Delay(1500);
        button.Content = "Copy";
    }

    private void UpdateButtons()
    {
        var run = Selected;
        bool exists = run is not null && File.Exists(run.FilePath);
        _reveal.IsEnabled = exists;
        _open.IsEnabled = exists && _openFile is not null && IsBusy?.Invoke() != true;
        _delete.IsEnabled = run is not null;
    }

    private async Task OpenSelectedAsync()
    {
        UpdateButtons();
        if (Selected is not { } run || !_open.IsEnabled) return;
        Close();
        await _openFile!(run.FilePath);
    }

    private async Task DeleteSelectedAsync()
    {
        if (Selected is not { } run) return;
        if (!await Msg.Ask(this, $"Delete this run of {run.FileName} ({Date(run.StartedUtc)}) from the history?", "Delete run")) return;
        try { await Task.Run(() => _store.DeleteRun(run.Id)); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            DebugLog.Warn("Could not delete a history run: " + ex.Message);
            await Msg.Error(this, "Could not delete the run: " + ex.Message);
            return;
        }
        int index = _list.SelectedIndex;
        await ReloadAsync();
        if (_list.ItemCount > 0) _list.SelectedIndex = Math.Clamp(index, 0, _list.ItemCount - 1);
    }

#if DEBUG
    /// <summary>Snapshot mode: loads the runs and waits until they are shown.</summary>
    internal async Task DebugLoadAsync()
    {
        await ReloadAsync();
        await Dispatcher.UIThread.InvokeAsync(() => { }, DispatcherPriority.Render);
    }

    internal void DebugSelect(int index) => _list.SelectedIndex = index;
#endif
}
