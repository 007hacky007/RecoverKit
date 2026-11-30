namespace RecoverKit.Core.Hashcat;

/// <summary>
/// The optional NVIDIA power limit for a whole attack (or a whole folder run), applied after the user
/// saw why administrator rights are needed.
/// </summary>
public static class PowerLimitGate
{
    /// <summary>
    /// Starts the power limit when it is enabled and the attack uses a GPU. Cancelled is true when the
    /// user cancelled at the confirmation; Session is null when no limit was applied.
    /// </summary>
    public static async Task<(PowerLimitSession? Session, bool Cancelled)> StartAsync(Settings s, IReadOnlyList<BackendDevice>? devices,
        Func<PowerLimitRequest, Task<ElevationChoice>>? confirm, Action<LogKind, string>? log, CancellationToken ct)
    {
        if (!s.GpuPowerLimit || !HashcatRunner.UsesGpu(s, devices))
            return (null, false);
        var request = NvidiaPower.BuildRequest(s, await PowerLimiter.QueryAsync());
        if (request is null) return (null, false);
        var choice = confirm is null ? ElevationChoice.WithoutPowerLimit : await confirm(request);
        if (choice == ElevationChoice.Cancel) return (null, true);
        if (choice == ElevationChoice.WithoutPowerLimit)
        {
            log?.Invoke(LogKind.Warning, "Running without the GPU power limit.");
            return (null, false);
        }
        var (session, error) = await PowerLimiter.StartAsync(request, ct);
        if (session is null)
        {
            log?.Invoke(LogKind.Warning, $"GPU power limit not applied ({error}); running without it.");
            return (null, false);
        }
        log?.Invoke(LogKind.Info, "GPU power limit set: " +
            string.Join(", ", request.Targets.Select(t => $"{PowerLimitRequest.Watts(t.Watts)} for {t.Name}")) + ".");
        return (session, false);
    }
}
