using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Checkin;
using FreeIpaNg.Agent.Core.Common;
using FreeIpaNg.Agent.Core.Events;
using FreeIpaNg.Agent.Core.Protocol;
using FreeIpaNg.Agent.Core.Rotation;
using FreeIpaNg.Agent.Core.State;
using FreeIpaNg.Agent.Core.Tests.Fakes;

namespace FreeIpaNg.Agent.Core.Tests;

public class RotationTests
{
    private const string Principal = "host/" + AgentHarness.Fqdn + "@CORP.EXAMPLE";

    private static async Task<AgentHarness> JoinedAsync()
    {
        var h = new AgentHarness();
        await h.EnrollToOperationalAsync();
        h.Clock.Advance(TimeSpan.FromHours(1));
        return h;
    }

    [Fact]
    public async Task Due_rotation_completes_all_phases()
    {
        using var h = await JoinedAsync();
        var old = h.CurrentMachinePassword();
        h.Clock.Advance(TimeSpan.FromDays(31));
        var outcome = await h.Rotator.RotateIfDueAsync(new MachinePasswordDirective(30, false), false, "ipa1.corp.example", CancellationToken.None);
        Assert.Equal(RotationOutcome.Rotated, outcome);
        var s = h.Store.LoadState();
        Assert.Equal(RotationPhase.Idle, s.Rotation.Phase);
        Assert.Null(s.Rotation.PendingPassword);
        var pw = h.CurrentMachinePassword();
        Assert.NotEqual(old, pw);
        Assert.Equal(pw, h.Kdc.Passwords[Principal]);
        Assert.Equal(pw, h.Ksetup.ComputerPassword);
        Assert.Equal(2, s.Identity!.Kvno);
        Assert.Equal(h.Clock.UtcNow, s.MachinePasswordLastSet);
        Assert.True(h.Sink.Has(EventIds.MachinePasswordRotated));
        Assert.DoesNotContain(pw, h.Sink.AllText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Not_due_does_nothing_and_jitter_moves_the_due_time_earlier()
    {
        using var h = await JoinedAsync();
        Assert.Equal(RotationOutcome.NotDue, await h.Rotator.RotateIfDueAsync(new MachinePasswordDirective(30, false), false, "ipa1.corp.example", CancellationToken.None));
        h.Jitter.Value = 1.0; // up to 10 % earlier: due after 27 days
        var s = h.Store.LoadState();
        s.Rotation.JitterFraction = null;
        h.Store.SaveState(s);
        h.Clock.Advance(TimeSpan.FromDays(27.1));
        Assert.Equal(RotationOutcome.Rotated, await h.Rotator.RotateIfDueAsync(new MachinePasswordDirective(30, false), false, "ipa1.corp.example", CancellationToken.None));
    }

    [Fact]
    public async Task Ambiguous_server_failure_then_probe_finds_new_password()
    {
        using var h = await JoinedAsync();
        h.Server.LoseNextRotateResponse = true;
        var outcome = await h.Rotator.RotateIfDueAsync(new MachinePasswordDirective(30, true), false, "ipa1.corp.example", CancellationToken.None);
        Assert.Equal(RotationOutcome.InProgress, outcome);
        Assert.Equal(RotationPhase.Pending, h.Store.LoadState().Rotation.Phase);

        // The server did change the key: recovery probes pw_new successfully and completes.
        var rec = await h.Rotator.RecoverAsync(CancellationToken.None);
        Assert.Equal(RotationOutcome.Recovered, rec);
        Assert.Equal(h.Kdc.Passwords[Principal], h.CurrentMachinePassword());
        Assert.Equal(RotationPhase.Idle, h.Store.LoadState().Rotation.Phase);
        Assert.True(h.Sink.Has(EventIds.MachinePasswordRecovered));
    }

    [Fact]
    public async Task Pending_with_unchanged_server_is_dropped()
    {
        using var h = await JoinedAsync();
        var cur = h.CurrentMachinePassword();
        var s = h.Store.LoadState();
        using (var pw = PasswordGenerator.MachinePassword())
        {
            s.Rotation = new RotationRecord { Phase = RotationPhase.Pending, PendingPassword = h.Protector.ProtectToBase64(pw), Server = "ipa1.corp.example", Started = h.Clock.UtcNow };
        }

        h.Store.SaveState(s);
        Assert.Equal(RotationOutcome.Aborted, await h.Rotator.RecoverAsync(CancellationToken.None));
        Assert.Equal(cur, h.CurrentMachinePassword());
        Assert.Equal(RotationPhase.Idle, h.Store.LoadState().Rotation.Phase);
    }

    [Fact]
    public async Task Both_passwords_rejected_is_broken_and_needs_reenrollment()
    {
        using var h = await JoinedAsync();
        var s = h.Store.LoadState();
        using (var pw = PasswordGenerator.MachinePassword())
        {
            s.Rotation = new RotationRecord { Phase = RotationPhase.Pending, PendingPassword = h.Protector.ProtectToBase64(pw), Server = "ipa1.corp.example" };
        }

        h.Store.SaveState(s);
        h.Kdc.Passwords[Principal] = "admin-reset-the-keys";
        Assert.Equal(RotationOutcome.Broken, await h.Rotator.RecoverAsync(CancellationToken.None));
        Assert.Equal(RotationPhase.Broken, h.Store.LoadState().Rotation.Phase);
        Assert.True(h.Sink.Has(EventIds.NeedsReenrollment));
    }

    [Fact]
    public async Task Network_error_during_recovery_keeps_pending()
    {
        using var h = await JoinedAsync();
        var s = h.Store.LoadState();
        using (var pw = PasswordGenerator.MachinePassword())
        {
            s.Rotation = new RotationRecord { Phase = RotationPhase.Pending, PendingPassword = h.Protector.ProtectToBase64(pw), Server = "ipa1.corp.example" };
        }

        h.Store.SaveState(s);
        h.Kdc.AllDown = true;
        Assert.Equal(RotationOutcome.InProgress, await h.Rotator.RecoverAsync(CancellationToken.None));
        Assert.Equal(RotationPhase.Pending, h.Store.LoadState().Rotation.Phase);
    }

    [Fact]
    public async Task Crash_after_server_done_finishes_locally()
    {
        using var h = await JoinedAsync();
        var s = h.Store.LoadState();
        using (var pw = PasswordGenerator.MachinePassword())
        {
            s.Rotation = new RotationRecord { Phase = RotationPhase.ServerDone, PendingPassword = h.Protector.ProtectToBase64(pw), Server = "ipa1.corp.example", Kvno = 7 };
            h.Kdc.Passwords[Principal] = pw.Reveal();
        }

        h.Store.SaveState(s);
        Assert.Equal(RotationOutcome.Rotated, await h.Rotator.RecoverAsync(CancellationToken.None));
        Assert.Equal(h.Kdc.Passwords[Principal], h.Ksetup.ComputerPassword);
        Assert.Equal(7, h.Store.LoadState().Identity!.Kvno);
    }

    [Fact]
    public async Task Server_guard_is_ambiguous_and_resolved_by_probing()
    {
        using var h = new AgentHarness();
        await h.EnrollToOperationalAsync();

        // Rotation right after join: the server refuses (10-minute guard); the probe shows the server unchanged.
        var outcome = await h.Rotator.RotateIfDueAsync(new MachinePasswordDirective(30, true), false, "ipa1.corp.example", CancellationToken.None);
        Assert.Equal(RotationOutcome.InProgress, outcome);
        Assert.Equal(RotationOutcome.Aborted, await h.Rotator.RecoverAsync(CancellationToken.None));
    }

    [Fact]
    public async Task Checkin_cycle_rotates_on_action_and_uses_new_password_afterwards()
    {
        using var h = await JoinedAsync();
        var r = await h.Checkin.RunAsync(new CheckinOptions { ForceMachinePasswordRotation = true }, CancellationToken.None);
        Assert.Equal(CheckinStatus.Completed, r.Status);
        var pw = h.CurrentMachinePassword();
        Assert.Equal(pw, h.Kdc.Passwords[Principal]);
        h.Clock.Advance(TimeSpan.FromHours(1));
        var r2 = await h.Checkin.RunAsync(new CheckinOptions(), CancellationToken.None);
        Assert.Equal(CheckinStatus.Completed, r2.Status);
        Assert.Equal(pw, h.Kdc.Logins[^1].Password);
    }
}
