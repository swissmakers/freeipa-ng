using System.Text.Json.Nodes;

namespace FreeIpaNg.Agent.Core.State;

/// <summary>A local account the agent manages (design §13.8).</summary>
public sealed class ManagedAccount
{
    public required string UniqueId { get; set; }

    public required string Uid { get; set; }

    public required string LocalName { get; set; }

    public required string Sid { get; set; }

    public string? Principal { get; set; }

    /// <summary>The explicit <c>ksetup /mapuser</c> mapping currently installed (principal), if any.</summary>
    public string? MappedPrincipal { get; set; }

    public string? MappedName { get; set; }

    public bool CreatedByAgent { get; set; }

    public bool Disabled { get; set; }

    public DateTimeOffset? DisabledAt { get; set; }

    public string? FullName { get; set; }
}

/// <summary>A local group the agent manages members of (design §12.3).</summary>
public sealed class ManagedGroup
{
    public required string Key { get; set; }

    public required string Sid { get; set; }

    public required string Name { get; set; }

    public bool CreatedByAgent { get; set; }

    /// <summary>Members (SIDs) the agent added itself.</summary>
    public List<string> AddedMembers { get; set; } = [];
}

public enum LedgerStatus
{
    Applied,
    Failed,
}

/// <summary>One applied policy setting (design §13.10 ledger).</summary>
public sealed class PolicyLedgerEntry
{
    public required string Key { get; set; }

    public required string Module { get; set; }

    public required string ItemDigest { get; set; }

    public required JsonObject Item { get; set; }

    public string? ItemId { get; set; }

    public string? Policy { get; set; }

    public long? Revision { get; set; }

    /// <summary>Module snapshot of the pre-fng state; <c>{"absent": true}</c> when nothing existed.</summary>
    public JsonObject? Previous { get; set; }

    public DateTimeOffset AppliedAt { get; set; }

    public LedgerStatus Status { get; set; }

    public string? Error { get; set; }

    /// <summary>Monotonic application order (reverts run in reverse order).</summary>
    public long Order { get; set; }
}

public sealed class PolicyLedger
{
    public Dictionary<string, PolicyLedgerEntry> Machine { get; set; } = new(StringComparer.Ordinal);

    /// <summary>Per-user ledgers keyed by SID.</summary>
    public Dictionary<string, Dictionary<string, PolicyLedgerEntry>> Users { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public long NextOrder { get; set; } = 1;

    public bool AuditOriginalBackedUp { get; set; }
}

/// <summary><c>ledger.json</c>: everything the agent changed and how to revert it.</summary>
public sealed class AgentLedger
{
    public int Schema { get; set; } = 1;

    /// <summary>Managed accounts keyed by IPA <c>ipaUniqueID</c>.</summary>
    public Dictionary<string, ManagedAccount> Accounts { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Managed groups keyed by <c>sid:&lt;SID&gt;</c> or <c>name:&lt;lowercase name&gt;</c>.</summary>
    public Dictionary<string, ManagedGroup> Groups { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public PolicyLedger Policy { get; set; } = new();

    /// <summary>Name of the LAPS account the agent created (<c>fng:laps</c>), if any.</summary>
    public string? CreatedLapsAccountSid { get; set; }

    /// <summary>Whether the logon task was installed.</summary>
    public bool LogonTaskInstalled { get; set; }
}
