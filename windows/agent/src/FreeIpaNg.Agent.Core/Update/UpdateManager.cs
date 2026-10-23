using System.Security.Cryptography;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.State;
using FreeIpaNg.Agent.Core.Transport;

namespace FreeIpaNg.Agent.Core.Update;

/// <summary>Compiled-in publisher pins (SHA-256 of the signer leaf certificate). Filled by the release build (IR-3).</summary>
public static class PublisherPins
{
    /// <summary>
    /// Default pins from the assembly metadata <c>FngPublisherPins</c> (MSBuild property of the release build).
    /// Empty in a developer build: without a compiled-in pin or the MSI property <c>PUBLISHER_SHA256</c>,
    /// self-update is refused (fail closed).
    /// </summary>
    public static readonly IReadOnlyList<string> Defaults = Load();

    private static List<string> Load()
        => typeof(PublisherPins).Assembly.GetCustomAttributes(typeof(System.Reflection.AssemblyMetadataAttribute), false)
            .OfType<System.Reflection.AssemblyMetadataAttribute>()
            .Where(a => a.Key == "FngPublisherPins" && a.Value is not null)
            .SelectMany(a => a.Value!.Split([';', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .Select(Fingerprint.NormalizeSha256)
            .OfType<string>()
            .ToList();
}

public enum UpdateOutcome
{
    None,
    NotNewer,
    Rejected,
    Started,
}

/// <summary>
/// Self-update (design §13.14): newer versions only; HTTPS download; SHA-256 per architecture, Authenticode
/// and a <b>local</b> publisher pin are all required. The server can never add pins.
/// </summary>
public sealed class UpdateManager
{
    public const long MaxMsiBytes = 512L * 1024 * 1024;

    private readonly IHttpTransport _http;
    private readonly ICodeSignatureVerifier _signature;
    private readonly IMsiInstaller _msi;
    private readonly IBootstrapSource _bootstrap;
    private readonly IAgentPaths _paths;
    private readonly AgentEventWriter _events;
    private readonly IClock _clock;
    private readonly AgentVersionInfo _version;

    public UpdateManager(IHttpTransport http, ICodeSignatureVerifier signature, IMsiInstaller msi, IBootstrapSource bootstrap,
        IAgentPaths paths, AgentEventWriter events, IClock clock, AgentVersionInfo version)
    {
        _http = http;
        _signature = signature;
        _msi = msi;
        _bootstrap = bootstrap;
        _paths = paths;
        _events = events;
        _clock = clock;
        _version = version;
    }

    public async Task<UpdateOutcome> EvaluateAsync(AgentState state, AgentDirective directive, string arch, IReadOnlyList<string> realmDomains,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(directive);
        ArgumentNullException.ThrowIfNull(realmDomains);
        if (directive.MinVersion is not null && SemVer.TryParse(directive.MinVersion, out var min)
            && SemVer.TryParse(_version.Version, out var cur0) && cur0! < min!)
        {
            _events.Warn(EventIds.UpdateAvailable, $"agent {_version.Version} is below the realm minimum {directive.MinVersion}");
        }

        var offer = directive.Update;
        if (offer is null)
        {
            return UpdateOutcome.None;
        }

        if (!SemVer.TryParse(offer.Version, out var offeredOrNull) || !SemVer.TryParse(_version.Version, out var current)
            || offeredOrNull is null || current is null || offeredOrNull <= current)
        {
            return UpdateOutcome.NotNewer;
        }

        var offered = offeredOrNull;

        if (string.Equals(state.Update.RejectedVersion, offered.ToString(), StringComparison.Ordinal)
            || (string.Equals(state.Update.LastStartedVersion, offered.ToString(), StringComparison.Ordinal)
                && state.Update.LastStartedAt is { } started && _clock.UtcNow - started < TimeSpan.FromHours(6)))
        {
            return UpdateOutcome.None;
        }

        var level = directive.UpdateRequired ? AgentEventLevel.Warning : AgentEventLevel.Information;
        _events.Write(EventIds.UpdateAvailable, level, $"agent update available {offered} (current {_version.Version})");

        var reject = Verify(offer, arch, out var url, out var expected);
        if (reject is not null)
        {
            return Reject(state, offered.ToString(), reject);
        }

        Directory.CreateDirectory(_paths.UpdatesDirectory);
        var file = Path.Combine(_paths.UpdatesDirectory, $"fng-agent-{offered}-{arch}.msi");
        var trust = IsInDomains(url!.Host, realmDomains) ? HttpTrust.IpaPinned : HttpTrust.SystemPlusIpa;
        try
        {
            await _http.DownloadToFileAsync(url, file, MaxMsiBytes, trust, cancellationToken);
        }
        catch (TransportException ex)
        {
            _events.Warn(EventIds.UpdateVerificationFailed, $"agent update download failed: {ex.Message}");
            TryDelete(file);
            return UpdateOutcome.None;
        }

        var actual = await HashFileAsync(file, cancellationToken);
        if (!Fingerprint.FixedTimeEqualsHex(actual, expected!))
        {
            TryDelete(file);
            return Reject(state, offered.ToString(), "SHA-256 mismatch");
        }

        var sig = _signature.Verify(file);
        if (!sig.Valid || sig.SignerSha256 is null)
        {
            TryDelete(file);
            return Reject(state, offered.ToString(), "Authenticode verification failed: " + (sig.Error ?? "invalid"));
        }

        var pins = PublisherPins.Defaults.Concat(_bootstrap.GetPublisherPins())
            .Select(Fingerprint.NormalizeSha256).OfType<string>().ToHashSet(StringComparer.Ordinal);
        if (!pins.Any(p => Fingerprint.FixedTimeEqualsHex(p, Fingerprint.NormalizeSha256(sig.SignerSha256) ?? string.Empty)))
        {
            TryDelete(file);
            return Reject(state, offered.ToString(), "signer is not a pinned publisher");
        }

        var log = Path.Combine(_paths.UpdatesDirectory, $"install-{offered}.log");
        await _msi.StartInstallAsync(file, log, cancellationToken);
        state.Update.LastStartedVersion = offered.ToString();
        state.Update.LastStartedAt = _clock.UtcNow;
        _events.Info(EventIds.UpdateInstalled, $"agent update {offered} verified; installation started");
        return UpdateOutcome.Started;
    }

    /// <summary>Checks URL and digest metadata; returns a rejection reason or null.</summary>
    public static string? Verify(AgentUpdateOffer offer, string arch, out Uri? url, out string? sha256)
    {
        ArgumentNullException.ThrowIfNull(offer);
        url = null;
        sha256 = SelectSha256(offer.Sha256, arch);
        if (sha256 is null)
        {
            return "no SHA-256 for this architecture";
        }

        var raw = offer.Url.Replace("{arch}", arch, StringComparison.Ordinal);
        if (!Uri.TryCreate(raw, UriKind.Absolute, out url) || url.Scheme != Uri.UriSchemeHttps)
        {
            url = null;
            return "update URL must be HTTPS";
        }

        return null;
    }

    /// <summary>Accepts a plain hex digest, <c>arch:hex</c>, or a list <c>x64:h1,arm64:h2</c> (space or comma separated).</summary>
    public static string? SelectSha256(string? value, string arch)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var plain = Fingerprint.NormalizeSha256(value);
        if (plain is not null && !value.Contains(':', StringComparison.Ordinal))
        {
            return plain;
        }

        foreach (var part in value.Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries))
        {
            var idx = part.IndexOf(':', StringComparison.Ordinal);
            if (idx > 0 && string.Equals(part[..idx], arch, StringComparison.OrdinalIgnoreCase))
            {
                return Fingerprint.NormalizeSha256(part[(idx + 1)..]);
            }
        }

        return null;
    }

    private UpdateOutcome Reject(AgentState state, string version, string reason)
    {
        state.Update.RejectedVersion = version;
        state.Update.RejectedReason = reason;
        _events.Error(EventIds.UpdateVerificationFailed, $"agent update {version} rejected: {reason}");
        return UpdateOutcome.Rejected;
    }

    private static bool IsInDomains(string host, IReadOnlyList<string> domains)
        => domains.Any(d => host.EndsWith("." + d, StringComparison.OrdinalIgnoreCase) || string.Equals(host, d, StringComparison.OrdinalIgnoreCase));

    private static async Task<string> HashFileAsync(string file, CancellationToken ct)
    {
        await using var fs = File.OpenRead(file);
        return Convert.ToHexStringLower(await SHA256.HashDataAsync(fs, ct));
    }

    private static void TryDelete(string file)
    {
        try
        {
            File.Delete(file);
        }
        catch (IOException)
        {
            // Left for the next cycle; the file is never executed without verification.
        }
    }
}
