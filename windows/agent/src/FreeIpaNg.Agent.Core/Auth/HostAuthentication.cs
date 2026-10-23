using System.Security.Cryptography;
using System.Text;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.State;

namespace FreeIpaNg.Agent.Core.Auth;

/// <summary>The current host credential: principal, realm, KDCs and the DPAPI-protected machine password.</summary>
public sealed record HostCredential(string Principal, string Realm, string ProtectedPassword, IReadOnlyList<string> Kdcs, string? KdcProxyUrl);

/// <summary>
/// <c>Authorization: Negotiate</c> as <c>host/&lt;fqdn&gt;</c> (design §8 DW-8, §13.12). The TGT is cached until
/// 80 % of its lifetime and is discarded on <see cref="Invalidate"/> (401, rotation).
/// </summary>
public sealed class HostNegotiateAuthenticator : INegotiateAuthenticator, IDisposable
{
    private readonly IKerberosClient _kerberos;
    private readonly ISecretProtector _protector;
    private readonly IClock _clock;
    private readonly Func<HostCredential?> _credential;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private IKerberosSession? _session;
    private DateTimeOffset _refreshAt;
    private string? _sessionPasswordBlob;

    public HostNegotiateAuthenticator(IKerberosClient kerberos, ISecretProtector protector, IClock clock, Func<HostCredential?> credential)
    {
        _kerberos = kerberos;
        _protector = protector;
        _clock = clock;
        _credential = credential;
    }

    public async Task<string> GetTokenAsync(string server, CancellationToken cancellationToken)
    {
        var session = await GetSessionAsync(cancellationToken);
        return await session.GetNegotiateTokenAsync("HTTP/" + server, cancellationToken);
    }

    /// <summary>Returns a valid TGT session, logging in when needed.</summary>
    public async Task<IKerberosSession> GetSessionAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var cred = _credential() ?? throw new InvalidOperationException("The host is not joined.");
            if (_session is not null && _clock.UtcNow < _refreshAt && string.Equals(_sessionPasswordBlob, cred.ProtectedPassword, StringComparison.Ordinal))
            {
                return _session;
            }

            _session?.Dispose();
            _session = null;
            using var pw = _protector.UnprotectFromBase64(cred.ProtectedPassword);
            var session = await _kerberos.LoginAsync(new KerberosLogin(cred.Principal, cred.Realm, pw, cred.Kdcs) { KdcProxyUrl = cred.KdcProxyUrl }, cancellationToken);
            var lifetime = session.EndTime - session.AuthTime;
            if (lifetime <= TimeSpan.Zero)
            {
                lifetime = TimeSpan.FromHours(1);
            }

            _refreshAt = session.AuthTime + TimeSpan.FromTicks((long)(lifetime.Ticks * 0.8));
            _session = session;
            _sessionPasswordBlob = cred.ProtectedPassword;
            return session;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Invalidate()
    {
        _gate.Wait();
        try
        {
            _session?.Dispose();
            _session = null;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        _session?.Dispose();
        _gate.Dispose();
    }

    public static HostCredential? FromState(AgentState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (state.Identity is null || state.MachinePassword is null)
        {
            return null;
        }

        var kdcs = KdcsFor(state, null);
        string? proxy = null;
        if (state.Realm is not null)
        {
            proxy = JsonAccess.OptString(state.Realm, "kdc_proxy");
        }

        return new HostCredential("host/" + state.Identity.Fqdn, state.Identity.Realm, state.MachinePassword, kdcs, proxy);
    }

    /// <summary>KDCs: the realm list, or the given server (an IPA server is a KDC) as fallback; pinned server first.</summary>
    public static IReadOnlyList<string> KdcsFor(AgentState state, string? pinnedServer)
    {
        ArgumentNullException.ThrowIfNull(state);
        var list = new List<string>();
        if (pinnedServer is not null)
        {
            list.Add(pinnedServer);
        }

        if (state.Realm is not null)
        {
            list.AddRange(JsonAccess.StringList(state.Realm, "kdcs"));
            if (list.Count == 0)
            {
                list.AddRange(JsonAccess.StringList(state.Realm, "servers"));
            }
        }

        if (list.Count == 0 && state.Identity?.EnrollmentServer is { } es)
        {
            list.Add(es);
        }

        return list.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }
}

/// <summary>Negotiate from one fixed login (admin enrollment; rotation with a fresh TGT on server S).</summary>
public sealed class LoginNegotiateAuthenticator : INegotiateAuthenticator, IDisposable
{
    private readonly IKerberosClient _kerberos;
    private readonly KerberosLogin _login;
    private IKerberosSession? _session;

    public LoginNegotiateAuthenticator(IKerberosClient kerberos, KerberosLogin login)
    {
        _kerberos = kerberos;
        _login = login;
    }

    public async Task<string> GetTokenAsync(string server, CancellationToken cancellationToken)
    {
        _session ??= await _kerberos.LoginAsync(_login, cancellationToken);
        return await _session.GetNegotiateTokenAsync("HTTP/" + server, cancellationToken);
    }

    public void Invalidate()
    {
        _session?.Dispose();
        _session = null;
    }

    public void Dispose() => Invalidate();
}

/// <summary>Server order and retry backoff (design §13.12 server selection).</summary>
public static class ServerSelection
{
    public const int MaxAttemptsPerServer = 5;

    /// <summary>The enrollment server first, then <paramref name="servers"/> rotated deterministically by SHA-256 of the FQDN.</summary>
    public static IReadOnlyList<string> Order(string? preferred, IReadOnlyList<string> servers, string fqdn)
    {
        ArgumentNullException.ThrowIfNull(servers);
        ArgumentNullException.ThrowIfNull(fqdn);
        var list = new List<string>();
        if (!string.IsNullOrEmpty(preferred))
        {
            list.Add(preferred.ToLowerInvariant());
        }

        var unique = servers.Select(s => s.ToLowerInvariant()).Distinct(StringComparer.Ordinal).ToList();
        if (unique.Count > 0)
        {
            var hash = SHA256.HashData(Encoding.UTF8.GetBytes(fqdn.ToLowerInvariant()));
            var offset = (int)(BitConverter.ToUInt32(hash, 0) % (uint)unique.Count);
            for (var i = 0; i < unique.Count; i++)
            {
                list.Add(unique[(offset + i) % unique.Count]);
            }
        }

        return list.Distinct(StringComparer.Ordinal).ToList();
    }

    /// <summary>Exponential backoff with full jitter: uniform in [0, min(cap, base·2^attempt)].</summary>
    public static TimeSpan Backoff(int attempt, double jitterFraction, TimeSpan baseDelay, TimeSpan cap)
    {
        var exp = Math.Min(cap.TotalSeconds, baseDelay.TotalSeconds * Math.Pow(2, Math.Max(0, attempt)));
        return TimeSpan.FromSeconds(exp * Math.Clamp(jitterFraction, 0, 1));
    }

    public static bool IsTransient(Exception ex)
        => ex is Transport.TransportException
            || (ex is HttpStatusException h && h.IsTransient)
            || (ex is KerberosAuthenticationException k && k.IsTransient)
            || (ex is WinJoinException w && w.IsTransient);
}
