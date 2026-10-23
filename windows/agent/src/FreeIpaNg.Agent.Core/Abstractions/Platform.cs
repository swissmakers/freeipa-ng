using System.Security.Cryptography;
using FreeIpaNg.Agent.Core.Common;

namespace FreeIpaNg.Agent.Core.Abstractions;

/// <summary>Wall clock (UTC).</summary>
public interface IClock
{
    DateTimeOffset UtcNow { get; }
}

/// <summary>Jitter source for check-in intervals and backoff (never <c>System.Random</c>).</summary>
public interface IJitter
{
    /// <summary>A uniformly distributed value in [0, 1).</summary>
    double NextFraction();
}

public sealed class SystemClock : IClock
{
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}

public sealed class CryptoJitter : IJitter
{
    public double NextFraction() => RandomNumberGenerator.GetInt32(int.MaxValue) / (double)int.MaxValue;
}

/// <summary>Protects secrets at rest. Windows: DPAPI (LocalMachine scope, fixed entropy; shared by the service and the elevated CLI).</summary>
public interface ISecretProtector
{
    byte[] Protect(ReadOnlySpan<byte> plaintext);

    byte[] Unprotect(ReadOnlySpan<byte> blob);
}

public static class SecretProtectorExtensions
{
    public static string ProtectToBase64(this ISecretProtector protector, SecretString secret)
    {
        ArgumentNullException.ThrowIfNull(protector);
        ArgumentNullException.ThrowIfNull(secret);
        var bytes = secret.ToUtf8Bytes();
        try
        {
            return Convert.ToBase64String(protector.Protect(bytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static SecretString UnprotectFromBase64(this ISecretProtector protector, string blob)
    {
        ArgumentNullException.ThrowIfNull(protector);
        var plain = protector.Unprotect(Convert.FromBase64String(blob));
        try
        {
            return SecretString.FromUtf8(plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }
}

/// <summary>One argument for <see cref="IProcessRunner"/>. Secret arguments are redacted in every log.</summary>
public sealed record ProcessArgument(string Value, bool IsSecret = false)
{
    public static implicit operator ProcessArgument(string value) => new(value);

    public static ProcessArgument FromString(string value) => new(value);

    public static ProcessArgument Secret(SecretString value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new ProcessArgument(value.Reveal(), true);
    }

    public override string ToString() => IsSecret ? SecretString.Redacted : Value;
}

public sealed record ProcessSpec(string FileName, IReadOnlyList<ProcessArgument> Arguments, TimeSpan Timeout)
{
    public string? WorkingDirectory { get; init; }

    /// <summary>Start and do not wait (msiexec self-update).</summary>
    public bool Detached { get; init; }

    public string ToRedactedCommandLine()
        => string.Join(' ', new[] { FileName }.Concat(Arguments.Select(a => a.IsSecret ? SecretString.Redacted : Quote(a.Value))));

    private static string Quote(string s) => s.Contains(' ', StringComparison.Ordinal) ? "\"" + s + "\"" : s;
}

public sealed record ProcessResult(int ExitCode, string StdOut, string StdErr);

/// <summary>Runs a tool with an argument list (no shell, <c>UseShellExecute=false</c>).</summary>
public interface IProcessRunner
{
    Task<ProcessResult> RunAsync(ProcessSpec spec, CancellationToken cancellationToken);
}

/// <summary>A tool returned a non-zero exit code.</summary>
public sealed class ToolFailedException : Exception
{
    public ToolFailedException()
    {
    }

    public ToolFailedException(string message)
        : base(message)
    {
    }

    public ToolFailedException(string message, Exception inner)
        : base(message, inner)
    {
    }

    public ToolFailedException(string tool, int exitCode, string detail)
        : base($"{tool} failed with exit code {exitCode}: {Truncate(detail)}")
    {
        Tool = tool;
        ExitCode = exitCode;
    }

    public string? Tool { get; }

    public int ExitCode { get; }

    private static string Truncate(string s)
    {
        s = s.Trim();
        return s.Length > 300 ? s[..300] : s;
    }
}

/// <summary>The machine-wide work-cycle lock (<c>Global\FreeIPA-ng-Agent</c>, design §13.3).</summary>
public interface IAgentLock
{
    /// <summary>Returns a handle, or <c>null</c> when the lock is held elsewhere after <paramref name="timeout"/>.</summary>
    IDisposable? TryAcquire(TimeSpan timeout);
}

/// <summary>Interactive console for the CLI.</summary>
public interface IAgentConsole
{
    void WriteLine(string text);

    void WriteError(string text);

    string? ReadLine(string prompt);

    /// <summary>Reads a secret without echo.</summary>
    SecretString? ReadSecret(string prompt);

    bool IsElevated { get; }
}

/// <summary>Well-known filesystem locations of the agent.</summary>
public interface IAgentPaths
{
    /// <summary><c>%ProgramData%\FreeIPA-ng\Agent</c>.</summary>
    string DataDirectory { get; }

    /// <summary>Directory of <c>ksetup.exe</c>, <c>secedit.exe</c>, ... (<c>%SystemRoot%\System32</c>).</summary>
    string SystemDirectory { get; }

    /// <summary><c>%ProgramFiles%\FreeIPA-ng\Agent\fng-agent.exe</c>.</summary>
    string AgentExecutable { get; }

    string BackupsDirectory => Path.Combine(DataDirectory, "backups");

    string SeceditDirectory => Path.Combine(DataDirectory, "secedit");

    string UsersDirectory => Path.Combine(DataDirectory, "users");

    string UpdatesDirectory => Path.Combine(DataDirectory, "updates");

    string DiagDirectory => Path.Combine(DataDirectory, "diag");

    string Tool(string exe) => Path.Combine(SystemDirectory, exe);
}

/// <summary>Applies the directory ACL of design §13.3 (protected; SYSTEM and Administrators full).</summary>
public interface IDirectorySecurer
{
    void SecureDataDirectory(string path);

    /// <summary>Grants read on <c>users\&lt;SID&gt;.json</c> to that SID.</summary>
    void GrantUserRead(string filePath, string sid);
}

/// <summary>Delays (backoff); abstracted so that state machines are testable without waiting.</summary>
public interface IDelay
{
    Task DelayAsync(TimeSpan delay, CancellationToken cancellationToken);
}

public sealed class TaskDelay : IDelay
{
    public Task DelayAsync(TimeSpan delay, CancellationToken cancellationToken) => Task.Delay(delay, cancellationToken);
}

/// <summary>The interactive user running the logon helper.</summary>
public interface ICurrentUser
{
    string Sid { get; }

    string Name { get; }
}

/// <summary>The running agent build.</summary>
public sealed record AgentVersionInfo(string Version)
{
    public static AgentVersionInfo FromAssembly(System.Reflection.Assembly assembly)
    {
        ArgumentNullException.ThrowIfNull(assembly);
        var info = assembly.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute), false)
            .OfType<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion;
        var v = info ?? assembly.GetName().Version?.ToString(3) ?? "0.0.0";
        var plus = v.IndexOf('+', StringComparison.Ordinal);
        return new AgentVersionInfo(plus >= 0 ? v[..plus] : v);
    }
}
