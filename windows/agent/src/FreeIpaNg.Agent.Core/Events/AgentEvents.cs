using System.Globalization;
using System.Text.RegularExpressions;
using FreeIpaNg.Agent.Core.Abstractions;

namespace FreeIpaNg.Agent.Core.Events;

/// <summary>Event IDs of log <c>FreeIPA-ng</c>, source <c>fng-agent</c> (design Appendix B).</summary>
public static class EventIds
{
    public const int ServiceStarted = 1000;
    public const int ServiceStopped = 1001;
    public const int ConfigurationLoaded = 1002;
    public const int StateMigrated = 1003;

    public const int EnrollmentStarted = 1100;
    public const int PreCheckFailed = 1101;
    public const int TrustBootstrapped = 1102;
    public const int CaPinMismatch = 1103;
    public const int Joined = 1104;
    public const int RealmConfigured = 1105;
    public const int RebootRequired = 1106;
    public const int Operational = 1107;
    public const int RolledBack = 1108;
    public const int TokenRedirected = 1109;
    public const int EnrollmentFailed = 1110;

    public const int CheckinCompleted = 1200;
    public const int ServerUnreachable = 1201;
    public const int AuthenticationFailed = 1202;
    public const int ClockSkew = 1203;

    public const int AccountCreated = 1300;
    public const int AccountDisabled = 1301;
    public const int AccountDeleted = 1302;
    public const int AccountNameConflict = 1303;
    public const int GroupMembershipChanged = 1304;
    public const int ProvisioningTruncated = 1305;

    public const int MachinePasswordRotated = 1400;
    public const int MachinePasswordRotationFailed = 1401;
    public const int MachinePasswordRecovered = 1402;
    public const int NeedsReenrollment = 1403;

    public const int LapsRotated = 1500;
    public const int LapsEscrowFailed = 1501;
    public const int LapsRotationRequested = 1502;

    public const int BitLockerEscrowed = 1600;
    public const int BitLockerEscrowFailed = 1601;

    public const int PolicyApplied = 1700;
    public const int PolicyItemFailed = 1701;
    public const int PolicyItemReverted = 1702;

    public const int UpdateAvailable = 1800;
    public const int UpdateInstalled = 1801;
    public const int UpdateVerificationFailed = 1802;

    public const int Unjoined = 1900;

    public const int InternalError = 9000;
}

/// <summary>
/// Writes events with defence-in-depth redaction. Callers pass identifiers only; the sink additionally
/// scrubs anything that looks like a token, JWE, password argument or recovery password.
/// </summary>
public sealed class AgentEventWriter
{
    private readonly IEventSink _sink;

    public AgentEventWriter(IEventSink sink)
    {
        _sink = sink;
    }

    public void Info(int id, string message) => Write(id, AgentEventLevel.Information, message);

    public void Warn(int id, string message) => Write(id, AgentEventLevel.Warning, message);

    public void Error(int id, string message) => Write(id, AgentEventLevel.Error, message);

    /// <summary>Internal error: exception type and a correlation id only (Appendix B, 9000).</summary>
    public string Internal(Exception exception, string context)
    {
        ArgumentNullException.ThrowIfNull(exception);
        var correlation = Guid.NewGuid().ToString("N", CultureInfo.InvariantCulture)[..12];
        Write(EventIds.InternalError, AgentEventLevel.Error,
            $"internal error in {context}: {exception.GetType().FullName} correlation={correlation}");
        return correlation;
    }

    public void Write(int id, AgentEventLevel level, string message)
        => _sink.Write(new AgentEvent(id, level, Redactor.Scrub(message)));
}

/// <summary>Scrubs secret-looking substrings from operator-facing text.</summary>
public static partial class Redactor
{
    public const string Mask = "***";

    public static string Scrub(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        var s = JoseCompact().Replace(text, Mask);
        s = RecoveryPassword().Replace(s, Mask);
        s = SetComputerPassword().Replace(s, "/setcomputerpassword " + Mask);
        s = KeyValueSecret().Replace(s, m => m.Groups[1].Value + Mask);
        s = Negotiate().Replace(s, "Negotiate " + Mask);
        s = LongBlob().Replace(s, Mask);
        return s;
    }

    // JWS / JWE compact serializations (3 or 5 base64url parts).
    [GeneratedRegex(@"\beyJ[A-Za-z0-9_-]{8,}(\.[A-Za-z0-9_-]*){2,4}")]
    private static partial Regex JoseCompact();

    // BitLocker recovery password: 8 groups of 6 digits.
    [GeneratedRegex(@"\b\d{6}(-\d{6}){7}\b")]
    private static partial Regex RecoveryPassword();

    [GeneratedRegex(@"/setcomputerpassword\s+\S+", RegexOptions.IgnoreCase)]
    private static partial Regex SetComputerPassword();

    [GeneratedRegex("((?:password|otp|token|secret|machine_password|recovery_password)\"?\\s*[:=]\\s*\"?)[^\"\\s,}]+", RegexOptions.IgnoreCase)]
    private static partial Regex KeyValueSecret();

    [GeneratedRegex(@"Negotiate\s+[A-Za-z0-9+/=]+")]
    private static partial Regex Negotiate();

    // Any very long base64-ish run (keys, blobs, machine passwords); 64-hex digests stay readable.
    [GeneratedRegex(@"[A-Za-z0-9+/_=-]{80,}")]
    private static partial Regex LongBlob();
}
