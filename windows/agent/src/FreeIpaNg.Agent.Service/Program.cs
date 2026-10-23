using FreeIpaNg.Agent.Core.Cli;
using FreeIpaNg.Agent.Core.UserLogon;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.EventLog;

namespace FreeIpaNg.Agent.Service;

internal static class Program
{
    public const string ServiceName = "fng-agent";
    public const string EventLogName = "FreeIPA-ng";
    public const string EventSourceName = "fng-agent";

    public static async Task<int> Main(string[] args)
    {
        CliCommand command;
        try
        {
            command = CliParser.Parse(args);
        }
        catch (CliUsageException ex)
        {
            await Console.Error.WriteLineAsync(ex.Message);
            await Console.Error.WriteLineAsync(CliParser.Usage);
            return 2;
        }

        if (command.Verb == "service" || (args.Length == 0 && WindowsServiceHelpers.IsWindowsService()))
        {
            await RunServiceAsync(args);
            return 0;
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        var services = new ServiceCollection();
        ConfigureLogging(services, userContext: command.Verb == "user-logon");
        services.AddFngAgent();
        await using var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });
        if (command.Verb == "user-logon")
        {
            return await provider.GetRequiredService<UserLogonRunner>().RunAsync(cts.Token);
        }

        return await provider.GetRequiredService<CliApp>().RunAsync(command, cts.Token);
    }

    private static async Task RunServiceAsync(string[] args)
    {
        // No appsettings.json, environment or user-secrets configuration: the service has no runtime knobs
        // besides its state files (smaller attack surface for a LocalSystem process).
        var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
        {
            Args = args,
            ContentRootPath = AppContext.BaseDirectory,
            DisableDefaults = true,
        });
        builder.Services.AddWindowsService(o => o.ServiceName = ServiceName);
        if (WindowsServiceHelpers.IsWindowsService())
        {
            builder.Services.AddSingleton<IHostLifetime, FngServiceLifetime>();
        }

        builder.Logging.ClearProviders();
        AddEventLog(builder.Logging);
        builder.Services.AddSingleton<SessionEvents>();
        builder.Services.AddFngAgent();
        builder.Services.AddHostedService<AgentWorker>();
        using var host = builder.Build();
        await host.RunAsync();
    }

    private static void ConfigureLogging(IServiceCollection services, bool userContext)
        => services.AddLogging(b =>
        {
            b.ClearProviders();
            if (!userContext)
            {
                // The logon helper runs unprivileged and does not write to the FreeIPA-ng log.
                AddEventLog(b);
            }
        });

    private static void AddEventLog(ILoggingBuilder logging)
    {
        logging.AddEventLog(new EventLogSettings { LogName = EventLogName, SourceName = EventSourceName });

        // Only the structured agent events (Appendix B) go to the log at Information; library noise needs Warning.
        logging.AddFilter<EventLogLoggerProvider>(string.Empty, LogLevel.Warning);
        logging.AddFilter<EventLogLoggerProvider>(typeof(Platform.Windows.EventLogSink).FullName, LogLevel.Information);
    }
}
