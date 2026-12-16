using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using RecoverKit.App.Ui;
using RecoverKit.Core;
using RecoverKit.Core.Attacks;
using RecoverKit.Core.Formats;
using RecoverKit.Core.Hashcat;

namespace RecoverKit.App.Views;

/// <summary>
/// Shows up to 1,000 generated candidate passwords for an <see cref="AttackSpec"/>, either from the
/// start of the attack or sampled across the whole wordlist / keyspace.
/// </summary>
internal sealed class CandidatePreviewWindow : Window
{
    private readonly AttackSpec _spec;
    private readonly HashTarget _target;
    private readonly PlannerContext _ctx;
    private readonly HashcatTool? _tool;

    private readonly Button _firstBtn;
    private readonly Button _sampledBtn;
    private readonly Button _refreshBtn;
    private readonly Button _copyBtn;
    private readonly TextBlock _status = L.Text("Loading...", dim: true);
    private readonly TextBox _output = new()
    {
        IsReadOnly = true,
        AcceptsReturn = true,
        FontFamily = Ui.Styles.Mono,
        FontSize = 12.5,
        TextWrapping = TextWrapping.NoWrap,
    };

    private bool _sampledMode;
    private CancellationTokenSource? _loadCts;

    public CandidatePreviewWindow(AttackSpec spec, HashTarget target, PlannerContext ctx, HashcatTool? tool, bool startSampled = true)
    {
        _spec = spec;
        _target = target;
        _ctx = ctx;
        _tool = tool;
        _sampledMode = startSampled;

        Title = "Preview combinations";
        Icon = Icons.AppIcon();
        Width = 620; Height = 520; MinWidth = 460; MinHeight = 360;
        CanMinimize = false; ShowInTaskbar = false;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;

        var heading = L.Text("Combination preview", bold: true, size: 17);
        heading.Foreground = Palette.TitleBrush;
        var sub = L.Text(spec.Describe(), dim: true, wrap: true);

        _firstBtn = L.Button("First 1,000", () => SetMode(sampled: false), 100);
        _sampledBtn = L.Button("Sampled across set", () => SetMode(sampled: true), 140);
        _refreshBtn = L.Button("Refresh sample", () => _ = LoadAsync(), 120);
        _copyBtn = L.Button("Copy all", () => _ = CopyAllAsync(), 90);

        var controls = L.Row(_firstBtn, _sampledBtn, _refreshBtn, _copyBtn);
        var header = L.Column(6, heading, sub, controls, _status);
        header.Margin = new Thickness(16, 12, 16, 8);

        var box = new Border
        {
            Margin = new Thickness(16, 0, 16, 8),
            BorderBrush = Palette.LineBrush,
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Background = Palette.PaneBrush,
            Child = _output,
        };

        var footer = L.Footer(L.Button("Close", Close, 90, isCancel: true));

        var root = new DockPanel();
        DockPanel.SetDock(header, Dock.Top);
        DockPanel.SetDock(footer, Dock.Bottom);
        root.Children.Add(header);
        root.Children.Add(footer);
        root.Children.Add(box);
        Content = root;

        Opened += (_, _) => SetMode(_sampledMode);
        Closed += (_, _) => _loadCts?.Cancel();
    }

    private void SetMode(bool sampled)
    {
        _sampledMode = sampled;
        _firstBtn.Classes.Set("accent", !sampled);
        _sampledBtn.Classes.Set("accent", sampled);
        _refreshBtn.IsVisible = sampled;
        _ = LoadAsync();
    }

    private async Task LoadAsync()
    {
        _loadCts?.Cancel();
        var cts = _loadCts = new CancellationTokenSource();
        var ct = cts.Token;

        _status.Foreground = Palette.DimBrush;
        _status.Text = _sampledMode ? "Sampling combinations across the set..." : "Generating first 1,000 combinations...";
        _output.Text = "";
        _copyBtn.IsEnabled = false;

        try
        {
            var items = _sampledMode
                ? await CandidatePreview.SampledAsync(_spec, _target, _ctx, _tool, CandidatePreview.DefaultCount, ct)
                : await CandidatePreview.FirstAsync(_spec, _target, _ctx, _tool, CandidatePreview.DefaultCount, ct);
            if (ct.IsCancellationRequested) return;

            if (items.Count == 0)
            {
                _status.Text = "No combinations could be generated for this step.";
                return;
            }

            _output.Text = string.Join(Environment.NewLine, items);
            _status.Text = _sampledMode
                ? $"Showing {items.Count:N0} sampled combinations across the set."
                : $"Showing first {items.Count:N0} combinations.";
            _copyBtn.IsEnabled = true;
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (ct.IsCancellationRequested) return;
            _status.Foreground = Palette.ErrorBrush;
            _status.Text = "Could not preview combinations: " + ex.Message;
        }
    }

    private async Task CopyAllAsync()
    {
        if (string.IsNullOrEmpty(_output.Text) || Clipboard is not { } cb) return;
        try { await Avalonia.Input.Platform.ClipboardExtensions.SetTextAsync(cb, _output.Text); }
        catch (Exception ex) when (ex is not OutOfMemoryException) { DebugLog.Warn("Clipboard: " + ex.Message); return; }
        _copyBtn.Content = "Copied";
        await Task.Delay(1500);
        _copyBtn.Content = "Copy all";
    }
}
