using System.Security;
using System.Text;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Policy;

namespace FreeIpaNg.Agent.Core.Tools;

/// <summary><see cref="ISecurityTemplate"/> over <c>secedit.exe</c> (design §13.10).</summary>
public sealed class SeceditTool : ISecurityTemplate
{
    private static readonly TimeSpan Timeout = TimeSpan.FromMinutes(5);
    private readonly IProcessRunner _runner;
    private readonly string _exe;
    private readonly string _workDir;

    public SeceditTool(IProcessRunner runner, string seceditPath, string workDirectory)
    {
        _runner = runner;
        _exe = seceditPath;
        _workDir = workDirectory;
    }

    public string DatabasePath => Path.Combine(_workDir, "fng.sdb");

    public async Task<string> ExportAsync(CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(_workDir);
        var cfg = Path.Combine(_workDir, "export.inf");
        File.Delete(cfg);
        var result = await _runner.RunAsync(new ProcessSpec(_exe,
            ["/export", "/cfg", cfg, "/areas", "SECURITYPOLICY", "USER_RIGHTS", "/quiet"], Timeout), cancellationToken);
        if (result.ExitCode != 0 || !File.Exists(cfg))
        {
            throw new ToolFailedException("secedit /export", result.ExitCode, result.StdOut + result.StdErr);
        }

        try
        {
            return TextFiles.Decode(await File.ReadAllBytesAsync(cfg, cancellationToken));
        }
        finally
        {
            File.Delete(cfg);
        }
    }

    public async Task ConfigureAsync(string infText, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(infText);
        Directory.CreateDirectory(_workDir);
        var cfg = Path.Combine(_workDir, "apply.inf");
        var log = Path.Combine(_workDir, "apply.log");
        File.Delete(DatabasePath);
        await File.WriteAllBytesAsync(cfg, TextFiles.EncodeUtf16LeBom(infText), cancellationToken);
        var result = await _runner.RunAsync(new ProcessSpec(_exe,
            ["/configure", "/db", DatabasePath, "/cfg", cfg, "/areas", "SECURITYPOLICY", "USER_RIGHTS", "/quiet", "/log", log], Timeout),
            cancellationToken);
        if (result.ExitCode != 0)
        {
            throw new ToolFailedException("secedit /configure", result.ExitCode, "see " + log);
        }
    }
}

/// <summary><see cref="IAuditPolicy"/> over <c>auditpol.exe</c>. The restore file keeps the backup's encoding. <b>[VERIFY T-14]</b></summary>
public sealed class AuditpolTool : IAuditPolicy
{
    private static readonly TimeSpan Timeout = TimeSpan.FromMinutes(2);
    private readonly IProcessRunner _runner;
    private readonly string _exe;
    private readonly string _workDir;
    private Func<string, byte[]> _encoder = s => Encoding.UTF8.GetBytes(s);

    public AuditpolTool(IProcessRunner runner, string auditpolPath, string workDirectory)
    {
        _runner = runner;
        _exe = auditpolPath;
        _workDir = workDirectory;
    }

    public async Task<string> BackupAsync(CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(_workDir);
        var file = Path.Combine(_workDir, "auditpol-current.csv");
        File.Delete(file);
        var result = await _runner.RunAsync(new ProcessSpec(_exe, ["/backup", "/file:" + file], Timeout), cancellationToken);
        if (result.ExitCode != 0 || !File.Exists(file))
        {
            throw new ToolFailedException("auditpol /backup", result.ExitCode, result.StdOut + result.StdErr);
        }

        var bytes = await File.ReadAllBytesAsync(file, cancellationToken);
        _encoder = bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE
            ? TextFiles.EncodeUtf16LeBom
            : bytes.Length >= 3 && bytes[0] == 0xEF ? TextFiles.EncodeUtf8Bom : s => Encoding.UTF8.GetBytes(s);
        return TextFiles.Decode(bytes);
    }

    public async Task RestoreAsync(string csvText, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(csvText);
        Directory.CreateDirectory(_workDir);
        var file = Path.Combine(_workDir, "auditpol-apply.csv");
        await File.WriteAllBytesAsync(file, _encoder(csvText), cancellationToken);
        var result = await _runner.RunAsync(new ProcessSpec(_exe, ["/restore", "/file:" + file], Timeout), cancellationToken);
        if (result.ExitCode != 0)
        {
            throw new ToolFailedException("auditpol /restore", result.ExitCode, result.StdOut + result.StdErr);
        }
    }
}

/// <summary><see cref="IScheduledTasks"/> over <c>schtasks.exe /Create /XML</c> (design §13.11).</summary>
public sealed class SchtasksTool : IScheduledTasks
{
    private static readonly TimeSpan Timeout = TimeSpan.FromMinutes(1);
    private readonly IProcessRunner _runner;
    private readonly string _exe;
    private readonly string _workDir;

    public SchtasksTool(IProcessRunner runner, string schtasksPath, string workDirectory)
    {
        _runner = runner;
        _exe = schtasksPath;
        _workDir = workDirectory;
    }

    public async Task CreateOrReplaceAsync(string taskPath, string taskXml, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(taskXml);
        Directory.CreateDirectory(_workDir);
        var file = Path.Combine(_workDir, "logon-task.xml");
        await File.WriteAllBytesAsync(file, TextFiles.EncodeUtf16LeBom(taskXml), cancellationToken);
        try
        {
            var result = await _runner.RunAsync(new ProcessSpec(_exe, ["/Create", "/TN", taskPath, "/XML", file, "/F"], Timeout), cancellationToken);
            if (result.ExitCode != 0)
            {
                throw new ToolFailedException("schtasks /Create", result.ExitCode, result.StdErr);
            }
        }
        finally
        {
            File.Delete(file);
        }
    }

    public async Task DeleteAsync(string taskPath, CancellationToken cancellationToken)
    {
        var result = await _runner.RunAsync(new ProcessSpec(_exe, ["/Delete", "/TN", taskPath, "/F"], Timeout), cancellationToken);
        if (result.ExitCode != 0)
        {
            throw new ToolFailedException("schtasks /Delete", result.ExitCode, result.StdErr);
        }
    }
}

/// <summary>The per-user logon task definition (design §13.11).</summary>
public static class LogonTask
{
    public const string TaskPath = @"\FreeIPA-ng\UserLogon";

    public static string BuildXml(string agentExecutable)
    {
        ArgumentNullException.ThrowIfNull(agentExecutable);
        var exe = SecurityElement.Escape("\"" + agentExecutable + "\"");
        return $"""
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <RegistrationInfo>
                <Author>freeipa-ng</Author>
                <Description>FreeIPA-ng user logon helper (drive maps, home drive, logon script)</Description>
                <URI>{SecurityElement.Escape(TaskPath)}</URI>
              </RegistrationInfo>
              <Triggers>
                <LogonTrigger>
                  <Enabled>true</Enabled>
                </LogonTrigger>
              </Triggers>
              <Principals>
                <Principal id="Users">
                  <GroupId>{WellKnownSids.Users}</GroupId>
                  <RunLevel>LeastPrivilege</RunLevel>
                </Principal>
              </Principals>
              <Settings>
                <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
                <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
                <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
                <AllowHardTerminate>true</AllowHardTerminate>
                <StartWhenAvailable>false</StartWhenAvailable>
                <AllowStartOnDemand>false</AllowStartOnDemand>
                <Enabled>true</Enabled>
                <Hidden>true</Hidden>
                <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>
                <Priority>7</Priority>
              </Settings>
              <Actions Context="Users">
                <Exec>
                  <Command>{exe}</Command>
                  <Arguments>user-logon</Arguments>
                </Exec>
              </Actions>
            </Task>
            """;
    }
}

/// <summary><see cref="IMsiInstaller"/>: <c>msiexec.exe /i &lt;msi&gt; /qn /norestart /l*v &lt;log&gt;</c>, detached (design §13.14).</summary>
public sealed class MsiexecTool : IMsiInstaller
{
    private readonly IProcessRunner _runner;
    private readonly string _exe;

    public MsiexecTool(IProcessRunner runner, string msiexecPath)
    {
        _runner = runner;
        _exe = msiexecPath;
    }

    public static ProcessSpec BuildSpec(string msiexec, string msiPath, string logPath)
        => new(msiexec, ["/i", msiPath, "/qn", "/norestart", "/l*v", logPath], TimeSpan.FromHours(1)) { Detached = true };

    public Task StartInstallAsync(string msiPath, string logPath, CancellationToken cancellationToken)
        => _runner.RunAsync(BuildSpec(_exe, msiPath, logPath), cancellationToken);
}
