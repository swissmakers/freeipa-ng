using System.Text.Json.Nodes;

namespace FreeIpaNg.Agent.Core.State;

/// <summary>Enrollment states (design §13.4).</summary>
public enum EnrollmentState
{
    New,
    PreChecks,
    Trust,
    Identity,
    Joining,
    Joined,
    RealmConfig,
    FirstSync,
    RebootPending,
    Verifying,
    Operational,
    RollingBack,
    Failed,
    Unjoined,
}

public enum CredentialKind
{
    None,
    Otp,
    Token,
    Admin,
}

/// <summary>Persisted enrollment progress. Secret fields are DPAPI blobs (base64).</summary>
public sealed class EnrollmentRecord
{
    public EnrollmentState State { get; set; } = EnrollmentState.New;

    public EnrollmentState? FailedStep { get; set; }

    public string? FailedCode { get; set; }

    /// <summary>Enrollment server FQDN (switches to the token's home server on <c>TokenWrongServer</c>).</summary>
    public string? Server { get; set; }

    public CredentialKind CredentialKind { get; set; }

    /// <summary>DPAPI(OTP or token) while enrolling; wiped in <c>Joined</c>.</summary>
    public string? Credential { get; set; }

    public bool CredentialReusable { get; set; }

    public string? CaPin { get; set; }

    public string? Domain { get; set; }

    public string RebootPolicy { get; set; } = "defer";

    public bool ServerGeneratedPassword { get; set; }

    /// <summary>Boot id recorded when <c>RebootPending</c> was entered.</summary>
    public string? RebootBootId { get; set; }

    public DateTimeOffset? VerifyingSince { get; set; }

    public DateTimeOffset? NextAttemptAt { get; set; }

    public int Attempts { get; set; }

    public DateTimeOffset? StartedAt { get; set; }

    public string? Fqdn { get; set; }

    public string? NetBiosName { get; set; }

    /// <summary>A <c>winjoin</c> call was sent; on restart in <c>Joining</c> the password is probed first.</summary>
    public bool JoinAttempted { get; set; }

    /// <summary>Realm to probe before the <c>winjoin</c> result is known (token claim, admin principal or upper(domain)).</summary>
    public string? RealmHint { get; set; }

    public string? AdminPrincipal { get; set; }

    public bool Rejoin { get; set; }

    public bool RebootRequired { get; set; }
}

/// <summary>The joined host identity (no secrets).</summary>
public sealed class HostIdentity
{
    public required string Fqdn { get; set; }

    public required string NetBiosName { get; set; }

    public required string Realm { get; set; }

    public required string Domain { get; set; }

    public required string HostPrincipal { get; set; }

    public string? HostUniqueId { get; set; }

    public int? Kvno { get; set; }

    public List<string> Enctypes { get; set; } = [];

    public string? DeviceId { get; set; }

    public string? EnrolledVia { get; set; }

    public string? EnrollmentServer { get; set; }
}

public enum RotationPhase
{
    Idle,
    Pending,
    ServerDone,
    LocalDone,
    Broken,
}

/// <summary>Two-phase machine password rotation state (design §13.6).</summary>
public sealed class RotationRecord
{
    public RotationPhase Phase { get; set; } = RotationPhase.Idle;

    /// <summary>DPAPI(pw_new).</summary>
    public string? PendingPassword { get; set; }

    /// <summary>The server S the rotation is pinned to.</summary>
    public string? Server { get; set; }

    public DateTimeOffset? Started { get; set; }

    public int? Kvno { get; set; }

    public DateTimeOffset? NextAttemptAt { get; set; }

    public int Attempts { get; set; }

    /// <summary>Jitter fraction chosen once per due period, so the due time is stable across cycles.</summary>
    public double? JitterFraction { get; set; }
}

public sealed class LapsPending
{
    public long Seq { get; set; }

    /// <summary>DPAPI(password).</summary>
    public required string Password { get; set; }

    /// <summary>JWE compact (ciphertext only).</summary>
    public required string Envelope { get; set; }

    public required string Account { get; set; }

    public required string Kid { get; set; }

    public DateTimeOffset Ts { get; set; }

    public bool Acked { get; set; }

    public int ApplyAttempts { get; set; }
}

/// <summary>LAPS state (design §10.3).</summary>
public sealed class LapsRecord
{
    public long Seq { get; set; }

    public long AppliedSeq { get; set; }

    public DateTimeOffset? AppliedAt { get; set; }

    public string? Account { get; set; }

    public LapsPending? Pending { get; set; }

    /// <summary>Set by the <c>rotate-laps</c> CLI verb or server action.</summary>
    public bool RotateRequested { get; set; }
}

/// <summary>Digests of the last sections that were applied without failures (sent as <c>have</c>).</summary>
public sealed class SectionDigests
{
    public string? Accounts { get; set; }

    public string? LocalGroups { get; set; }

    public string? Policy { get; set; }

    public string? Realm { get; set; }
}

public sealed record ApplyFailure(string Key, string Id, string Error);

/// <summary>What the last apply did; reported in the next check-in.</summary>
public sealed class ApplyReport
{
    public string? PolicyDigest { get; set; }

    public string? AccountsDigest { get; set; }

    public string? GroupsDigest { get; set; }

    public DateTimeOffset? AppliedAt { get; set; }

    public List<ApplyFailure> Failures { get; set; } = [];

    public List<string> Errors { get; set; } = [];
}

public sealed class UpdateRecord
{
    public string? LastStartedVersion { get; set; }

    public DateTimeOffset? LastStartedAt { get; set; }

    public string? RejectedVersion { get; set; }

    public string? RejectedReason { get; set; }
}

/// <summary><c>state.json</c> (design §13.3; <c>"schema": 1</c>).</summary>
public sealed class AgentState
{
    public const int CurrentSchema = 1;

    public int Schema { get; set; } = CurrentSchema;

    public EnrollmentRecord Enrollment { get; set; } = new();

    public HostIdentity? Identity { get; set; }

    /// <summary>DPAPI(current machine password).</summary>
    public string? MachinePassword { get; set; }

    public DateTimeOffset? MachinePasswordLastSet { get; set; }

    /// <summary>The last full realm section (or the realm data of <c>winjoin</c>).</summary>
    public JsonObject? Realm { get; set; }

    /// <summary>The pinned IPA CA bundle (PEM) accepted at trust bootstrap or updated from the realm section.</summary>
    public string? CaBundlePem { get; set; }

    public RotationRecord Rotation { get; set; } = new();

    public LapsRecord Laps { get; set; } = new();

    public SectionDigests Digests { get; set; } = new();

    public ApplyReport LastApply { get; set; } = new();

    /// <summary>Server actions the agent completed and reports as applied.</summary>
    public List<string> CompletedActions { get; set; } = [];

    public DateTimeOffset? LastCheckin { get; set; }

    public string? LastCheckinServer { get; set; }

    public UpdateRecord Update { get; set; } = new();

    /// <summary>The last <c>laps</c> section (public escrow key, kid, sequence numbers).</summary>
    public JsonObject? LapsDirective { get; set; }

    /// <summary>The last <c>bitlocker</c> section (public escrow key, kid, escrowed protectors).</summary>
    public JsonObject? BitLockerDirective { get; set; }

    /// <summary>Set when a check-in or the CLI asks for a full resync (digests are not sent).</summary>
    public bool ResyncRequested { get; set; }

    public bool IsJoined => Identity is not null && MachinePassword is not null
        && Enrollment.State is EnrollmentState.Joined or EnrollmentState.RealmConfig or EnrollmentState.FirstSync
            or EnrollmentState.RebootPending or EnrollmentState.Verifying or EnrollmentState.Operational;
}

/// <summary><c>cache.json</c>: the last full sections, for logon-time application and failure retries.</summary>
public sealed class SectionCache
{
    public int Schema { get; set; } = 1;

    public JsonObject? Accounts { get; set; }

    public JsonObject? LocalGroups { get; set; }

    public JsonObject? Policy { get; set; }
}
