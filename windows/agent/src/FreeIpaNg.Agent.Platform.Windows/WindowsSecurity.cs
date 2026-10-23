using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;

namespace FreeIpaNg.Agent.Platform.Windows;

/// <summary>
/// DPAPI, <c>LocalMachine</c> scope, entropy <c>FreeIPA-ng-Agent-v1</c> (design §13.2, §13.3).
/// </summary>
/// <remarks>
/// The service (LocalSystem) and the elevated CLI (<c>fng-agent enroll</c>, <c>checkin</c>,
/// <c>rotate-machine-password</c>, which run as the interactive administrator) share <c>state.json</c>.
/// With <c>CurrentUser</c> scope each of them could only read the secrets the other did not write: an
/// enrollment from the CLI left a machine password the service could not decrypt, and a CLI rotation could
/// leave the server re-keyed with a password only the administrator's profile can decrypt. The blobs are
/// confidential through the data directory ACL (SYSTEM and Administrators only, §13.3); offline, the
/// <c>LocalMachine</c> key is protected by the same LSA secret (<c>DPAPI_SYSTEM</c>) as SYSTEM's user key.
/// </remarks>
public sealed class DpapiSecretProtector : ISecretProtector
{
    public const DataProtectionScope Scope = DataProtectionScope.LocalMachine;

    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("FreeIPA-ng-Agent-v1");

    public byte[] Protect(ReadOnlySpan<byte> plaintext) => ProtectedData.Protect(plaintext.ToArray(), Entropy, Scope);

    public byte[] Unprotect(ReadOnlySpan<byte> blob) => ProtectedData.Unprotect(blob.ToArray(), Entropy, Scope);
}

/// <summary>Protected ACL: SYSTEM and Administrators full control, nothing else (design §13.3).</summary>
public sealed class WindowsDirectorySecurer : IDirectorySecurer
{
    private static readonly SecurityIdentifier System = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Admins = new(WellKnownSidType.BuiltinAdministratorsSid, null);

    public void SecureDataDirectory(string path)
    {
        var dir = Directory.CreateDirectory(path);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(Admins);
        foreach (var sid in new[] { System, Admins })
        {
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        }

        dir.SetAccessControl(security);
    }

    public void GrantUserRead(string filePath, string sid)
    {
        var file = new FileInfo(filePath);
        var security = file.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid), FileSystemRights.Read, AccessControlType.Allow));
        file.SetAccessControl(security);
    }
}

/// <summary>
/// <c>Global\FreeIPA-ng-Agent</c>. A Win32 mutex is thread-affine while work cycles are async, so a dedicated
/// thread owns the mutex for the lifetime of the handle.
/// </summary>
public sealed class GlobalMutexLock : IAgentLock
{
    public const string Name = @"Global\FreeIPA-ng-Agent";

    public IDisposable? TryAcquire(TimeSpan timeout)
    {
        var acquired = new ManualResetEventSlim(false);
        var release = new ManualResetEventSlim(false);
        var ok = false;
        var thread = new Thread(() =>
        {
            using var mutex = new Mutex(false, Name);
            try
            {
                ok = mutex.WaitOne(timeout);
            }
            catch (AbandonedMutexException)
            {
                ok = true;
            }

            acquired.Set();
            if (!ok)
            {
                return;
            }

            release.Wait();
            mutex.ReleaseMutex();
        })
        {
            IsBackground = true,
            Name = "fng-agent-lock",
        };
        thread.Start();
        acquired.Wait();
        acquired.Dispose();
        if (!ok)
        {
            release.Dispose();
            return null;
        }

        return new Handle(release, thread);
    }

    private sealed class Handle : IDisposable
    {
        private readonly ManualResetEventSlim _release;
        private readonly Thread _thread;
        private int _disposed;

        public Handle(ManualResetEventSlim release, Thread thread)
        {
            _release = release;
            _thread = thread;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 1)
            {
                return;
            }

            _release.Set();
            _thread.Join(TimeSpan.FromSeconds(10));
            _release.Dispose();
        }
    }
}

public sealed class WindowsConsole : IAgentConsole
{
    public bool IsElevated
    {
        get
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    public void WriteLine(string text) => Console.Out.WriteLine(text);

    public void WriteError(string text) => Console.Error.WriteLine(text);

    public string? ReadLine(string prompt)
    {
        Console.Out.Write(prompt);
        return Console.In.ReadLine();
    }

    public SecretString? ReadSecret(string prompt)
    {
        Console.Out.Write(prompt);
        var buffer = new List<char>();
        try
        {
            while (true)
            {
                var key = Console.ReadKey(intercept: true);
                if (key.Key == ConsoleKey.Enter)
                {
                    break;
                }

                if (key.Key == ConsoleKey.Backspace)
                {
                    if (buffer.Count > 0)
                    {
                        buffer.RemoveAt(buffer.Count - 1);
                    }

                    continue;
                }

                if (!char.IsControl(key.KeyChar))
                {
                    buffer.Add(key.KeyChar);
                }
            }

            Console.Out.WriteLine();
            return new SecretString(buffer.ToArray());
        }
        catch (InvalidOperationException)
        {
            // Input is redirected: read a line instead (no echo occurs on redirected input).
            var line = Console.In.ReadLine();
            return line is null ? null : new SecretString(line);
        }
        finally
        {
            for (var i = 0; i < buffer.Count; i++)
            {
                buffer[i] = '\0';
            }
        }
    }
}

public sealed class WindowsCurrentUser : ICurrentUser
{
    public string Sid
    {
        get
        {
            using var id = WindowsIdentity.GetCurrent();
            return id.User!.Value;
        }
    }

    public string Name
    {
        get
        {
            using var id = WindowsIdentity.GetCurrent();
            return id.Name;
        }
    }
}

public sealed class WindowsAgentPaths : IAgentPaths
{
    public string DataDirectory { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "FreeIPA-ng", "Agent");

    public string SystemDirectory { get; } = Environment.SystemDirectory;

    public string AgentExecutable { get; } = Environment.ProcessPath
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "FreeIPA-ng", "Agent", "fng-agent.exe");
}

/// <summary><see cref="IProcessRunner"/> over <see cref="Process"/>: argument lists, no shell, no window.</summary>
public sealed class WindowsProcessRunner : IProcessRunner
{
    public async Task<ProcessResult> RunAsync(ProcessSpec spec, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(spec);
        var psi = new ProcessStartInfo(spec.FileName)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = !spec.Detached,
            RedirectStandardError = !spec.Detached,
            RedirectStandardInput = false,
            WorkingDirectory = spec.WorkingDirectory ?? Environment.SystemDirectory,
        };
        foreach (var a in spec.Arguments)
        {
            psi.ArgumentList.Add(a.Value);
        }

        using var process = Process.Start(psi) ?? throw new InvalidOperationException("process did not start: " + spec.ToRedactedCommandLine());
        if (spec.Detached)
        {
            return new ProcessResult(0, string.Empty, string.Empty);
        }

        var stdout = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderr = process.StandardError.ReadToEndAsync(cancellationToken);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(spec.Timeout);
        try
        {
            await process.WaitForExitAsync(cts.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            process.Kill(entireProcessTree: true);
            throw new ToolFailedException(Path.GetFileName(spec.FileName), -1, "timed out");
        }

        return new ProcessResult(process.ExitCode, await stdout, await stderr);
    }
}
