using System.Net.NetworkInformation;
using System.ServiceProcess;
using System.Threading.Channels;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.Runtime;
using FreeIpaNg.Agent.Platform.Windows;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace FreeIpaNg.Agent.Service;

/// <summary>Session logons reported by the SCM (<c>SERVICE_CONTROL_SESSIONCHANGE</c>), as SIDs.</summary>
internal sealed class SessionEvents
{
    private readonly Channel<string> _channel = Channel.CreateBounded<string>(new BoundedChannelOptions(64) { FullMode = BoundedChannelFullMode.DropOldest });

    public ChannelReader<string> Reader => _channel.Reader;

    public void Post(string sid) => _channel.Writer.TryWrite(sid);
}

/// <summary>The Windows service lifetime with session-change notifications enabled (design §13.10 user registry).</summary>
internal sealed class FngServiceLifetime : WindowsServiceLifetime
{
    private readonly SessionEvents _sessions;

    public FngServiceLifetime(IHostEnvironment environment, IHostApplicationLifetime applicationLifetime, ILoggerFactory loggerFactory,
        IOptions<HostOptions> optionsAccessor, IOptions<WindowsServiceLifetimeOptions> windowsServiceOptionsAccessor, SessionEvents sessions)
        : base(environment, applicationLifetime, loggerFactory, optionsAccessor, windowsServiceOptionsAccessor)
    {
        _sessions = sessions;
        CanHandleSessionChangeEvent = true;
    }

    protected override void OnSessionChange(SessionChangeDescription changeDescription)
    {
        if (changeDescription.Reason == SessionChangeReason.SessionLogon
            && WindowsSessions.GetSessionUserSid((uint)changeDescription.SessionId) is { } sid)
        {
            _sessions.Post(sid);
        }

        base.OnSessionChange(changeDescription);
    }
}

/// <summary>The service loop: work cycles on the check-in interval, user policy at session logon.</summary>
internal sealed class AgentWorker : BackgroundService
{
    private readonly AgentRuntime _runtime;
    private readonly AgentEventWriter _events;
    private readonly IDirectorySecurer _securer;
    private readonly IAgentPaths _paths;
    private readonly IClock _clock;
    private readonly SessionEvents _sessions;
    private readonly AgentVersionInfo _version;

    public AgentWorker(AgentRuntime runtime, AgentEventWriter events, IDirectorySecurer securer, IAgentPaths paths, IClock clock,
        SessionEvents sessions, AgentVersionInfo version)
    {
        _runtime = runtime;
        _events = events;
        _securer = securer;
        _paths = paths;
        _clock = clock;
        _sessions = sessions;
        _version = version;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _securer.SecureDataDirectory(_paths.DataDirectory);
        _events.Info(EventIds.ServiceStarted, $"fng-agent {_version.Version} started");
        await WaitForNetworkAsync(stoppingToken);

        var due = _clock.UtcNow;
        while (!stoppingToken.IsCancellationRequested)
        {
            if (_clock.UtcNow >= due)
            {
                TimeSpan delay;
                try
                {
                    delay = await _runtime.RunCycleAsync(CycleKind.Scheduled, stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
#pragma warning disable CA1031 // The service survives any failure of a work cycle; the error is logged as event 9000.
                catch (Exception ex)
#pragma warning restore CA1031
                {
                    _events.Internal(ex, "work cycle");
                    delay = TimeSpan.FromMinutes(5);
                }

                due = _clock.UtcNow + delay;
            }

            using var wait = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            wait.CancelAfter(Max(due - _clock.UtcNow, TimeSpan.FromSeconds(1)));
            try
            {
                var sid = await _sessions.Reader.ReadAsync(wait.Token);
                await _runtime.OnUserLogonAsync(sid, stoppingToken);
            }
            catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
            {
                // Next cycle is due.
            }
#pragma warning disable CA1031 // Logon-time policy failures are retried at the next cycle.
            catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
            {
                _events.Internal(ex, "user logon");
            }
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        await base.StopAsync(cancellationToken);
        _events.Info(EventIds.ServiceStopped, "fng-agent stopped");
    }

    private static TimeSpan Max(TimeSpan a, TimeSpan b) => a > b ? a : b;

    private async Task WaitForNetworkAsync(CancellationToken ct)
    {
        var deadline = _clock.UtcNow + TimeSpan.FromMinutes(2);
        while (!NetworkInterface.GetIsNetworkAvailable() && _clock.UtcNow < deadline)
        {
            await Task.Delay(TimeSpan.FromSeconds(5), ct);
        }
    }
}
