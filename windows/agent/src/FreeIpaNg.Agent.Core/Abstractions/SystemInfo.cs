using FreeIpaNg.Agent.Core.Common;

namespace FreeIpaNg.Agent.Core.Abstractions;

/// <summary>Facts about the local Windows installation used for pre-checks and inventory.</summary>
public sealed record SystemFacts
{
    /// <summary><c>HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EditionID</c>, e.g. <c>Enterprise</c>.</summary>
    public required string EditionId { get; init; }

    /// <summary><c>InstallationType</c>: <c>Client</c>, <c>Server</c>, <c>Server Core</c>.</summary>
    public required string InstallationType { get; init; }

    /// <summary>Human-readable product name and display version, e.g. <c>Windows 11 Enterprise 24H2</c>.</summary>
    public required string OsVersion { get; init; }

    /// <summary><c>10.0.&lt;CurrentBuild&gt;.&lt;UBR&gt;</c>.</summary>
    public required string OsBuild { get; init; }

    /// <summary><c>x64</c> or <c>arm64</c>.</summary>
    public required string Architecture { get; init; }

    /// <summary>NetBIOS computer name (uppercase).</summary>
    public required string NetBiosName { get; init; }

    /// <summary>DNS host name (first label) as configured.</summary>
    public required string DnsHostName { get; init; }

    /// <summary>Primary DNS suffix (<c>NV Domain</c>); empty if none.</summary>
    public required string PrimaryDnsSuffix { get; init; }

    /// <summary><c>NetGetJoinInformation</c> returned <c>NetSetupDomainName</c>.</summary>
    public required bool IsAdJoined { get; init; }

    /// <summary><c>NetGetAadJoinInformation</c> returned join information.</summary>
    public required bool IsEntraJoined { get; init; }

    /// <summary>SMBIOS UUID (uppercase, no braces); fallback <c>MachineGuid</c>.</summary>
    public required string DeviceId { get; init; }

    public IReadOnlyList<string> MacAddresses { get; init; } = [];
}

public interface ISystemInfo
{
    SystemFacts GetFacts();

    IReadOnlyList<string> GetIpAddresses();

    /// <summary>Names of users with an interactive or remote session (<c>DOMAIN\user</c> or <c>user</c>).</summary>
    IReadOnlyList<string> GetLoggedOnUsers();

    TimeSpan GetUptime();

    /// <summary>A value that changes on every boot (the boot time, rounded to seconds).</summary>
    string GetBootId();
}

/// <summary>Sets the primary DNS suffix (<c>SetComputerNameExW(ComputerNamePhysicalDnsDomain)</c>).</summary>
public interface IComputerIdentity
{
    void SetPrimaryDnsSuffix(string domain);
}

public enum RebootPolicy
{
    /// <summary>Wait for an administrator or user reboot (default).</summary>
    Defer,

    /// <summary><c>InitiateShutdown</c> with a 10-minute warning.</summary>
    Auto,

    /// <summary>Reboot immediately.</summary>
    Now,
}

public interface IReboot
{
    /// <summary>Requests a reboot. <paramref name="delay"/> is the user warning period.</summary>
    void RequestReboot(TimeSpan delay, string message);
}

/// <summary>Values the MSI wrote to <c>HKLM\SOFTWARE\FreeIPA-ng\Agent\Bootstrap</c> (design §13.15).</summary>
public sealed class BootstrapSettings : IDisposable
{
    public string? EnrollUrl { get; init; }

    public SecretString? EnrollToken { get; init; }

    public string? EnrollTokenFile { get; init; }

    public SecretString? EnrollOtp { get; init; }

    public string? CaSha256 { get; init; }

    public string? Domain { get; init; }

    public string? RebootPolicy { get; init; }

    public bool HasCredential => EnrollToken is not null || EnrollOtp is not null || !string.IsNullOrEmpty(EnrollTokenFile);

    public void Dispose()
    {
        EnrollToken?.Dispose();
        EnrollOtp?.Dispose();
    }
}

public interface IBootstrapSource
{
    BootstrapSettings? Read();

    /// <summary>Deletes the secret values (token, OTP, token file) after they were moved into DPAPI state.</summary>
    void DeleteSecrets();

    /// <summary>Local publisher pins (<c>PublisherThumbprints</c>, set by the MSI property <c>PUBLISHER_SHA256</c>).</summary>
    IReadOnlyList<string> GetPublisherPins();
}
