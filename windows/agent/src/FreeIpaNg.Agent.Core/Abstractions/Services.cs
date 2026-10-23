using FreeIpaNg.Agent.Core.Common;

namespace FreeIpaNg.Agent.Core.Abstractions;

/// <summary>A BitLocker numerical-password protector (design §10.4).</summary>
public sealed record BitLockerProtector(string VolumeId, string DriveLetter, string ProtectorId, SecretString RecoveryPassword);

/// <summary>Windows: WMI <c>root\CIMV2\Security\MicrosoftVolumeEncryption:Win32_EncryptableVolume</c>.</summary>
public interface IBitLocker
{
    /// <summary>
    /// Every numerical-password protector of every volume that is protected or has any protector.
    /// The caller disposes the returned secrets.
    /// </summary>
    IReadOnlyList<BitLockerProtector> GetNumericalPasswordProtectors();
}

/// <summary>Self-update installer (Windows: <c>msiexec.exe</c> started detached).</summary>
public interface IMsiInstaller
{
    Task StartInstallAsync(string msiPath, string logPath, CancellationToken cancellationToken);
}

public sealed record CodeSignatureResult(bool Valid, string? SignerSha256, string? SignerSubject, string? Error);

/// <summary>Authenticode verification (Windows: <c>WinVerifyTrust(WINTRUST_ACTION_GENERIC_VERIFY_V2)</c>).</summary>
public interface ICodeSignatureVerifier
{
    CodeSignatureResult Verify(string filePath);
}

public enum AgentEventLevel
{
    Information,
    Warning,
    Error,
}

/// <summary>A structured Event Log record (Appendix B). Messages contain identifiers only.</summary>
public sealed record AgentEvent(int Id, AgentEventLevel Level, string Message);

/// <summary>Event Log <c>FreeIPA-ng</c> / source <c>fng-agent</c>.</summary>
public interface IEventSink
{
    void Write(AgentEvent agentEvent);
}

/// <summary>Atomic JSON documents under the data directory (<c>state.json</c>, <c>ledger.json</c>, <c>cache.json</c>).</summary>
public interface IStateStore
{
    T? Load<T>(string name)
        where T : class;

    void Save<T>(string name, T value)
        where T : class;

    void Delete(string name);
}
