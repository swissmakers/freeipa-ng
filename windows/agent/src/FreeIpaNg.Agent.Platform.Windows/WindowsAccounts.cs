using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;
using static FreeIpaNg.Agent.Platform.Windows.Native.NativeMethods;

namespace FreeIpaNg.Agent.Platform.Windows;

/// <summary>SID ↔ local name helpers.</summary>
internal static class SidNames
{
    public static string NameOf(string sid)
    {
        var account = (NTAccount)new SecurityIdentifier(sid).Translate(typeof(NTAccount));
        var value = account.Value;
        var slash = value.IndexOf('\\', StringComparison.Ordinal);
        return slash >= 0 ? value[(slash + 1)..] : value;
    }

    public static string? SidOf(string name, string? authority = null)
    {
        try
        {
            return ((SecurityIdentifier)new NTAccount(authority ?? Environment.MachineName, name).Translate(typeof(SecurityIdentifier))).Value;
        }
        catch (IdentityNotMappedException)
        {
            return null;
        }
    }

    public static void Check(int status, string operation)
    {
        if (status != NERR_Success)
        {
            throw new Win32Exception(status, operation + " failed");
        }
    }

    public static string? PtrToString(IntPtr p) => p == IntPtr.Zero ? null : Marshal.PtrToStringUni(p);
}

/// <summary><see cref="ILocalAccounts"/> over netapi32 (design §13.8).</summary>
public sealed class NetApiLocalAccounts : ILocalAccounts
{
    public IReadOnlyList<LocalAccountInfo> List()
    {
        var result = new List<LocalAccountInfo>();
        uint resume = 0;
        int status;
        do
        {
            status = NetUserEnum(null, 0, FILTER_NORMAL_ACCOUNT, out var buf, MAX_PREFERRED_LENGTH, out var read, out _, ref resume);
            if (status is not NERR_Success and not ERROR_MORE_DATA)
            {
                throw new Win32Exception(status, "NetUserEnum failed");
            }

            try
            {
                // USER_INFO_0 contains a single name pointer. Only NetUserGetInfo supports level 23.
                for (var i = 0; i < read; i++)
                {
                    var name = SidNames.PtrToString(Marshal.ReadIntPtr(buf, checked(i * IntPtr.Size)))!;
                    if (ReadAccount(name) is { } account)
                    {
                        result.Add(account);
                    }
                }
            }
            finally
            {
                if (buf != IntPtr.Zero)
                {
                    _ = NetApiBufferFree(buf);
                }
            }
        }
        while (status == ERROR_MORE_DATA);

        return result;
    }

    private static LocalAccountInfo? ReadAccount(string name)
    {
        var status = NetUserGetInfo(null, name, 23, out var buf);
        if (status == NERR_UserNotFound)
        {
            return null; // Removed between enumeration and lookup.
        }

        SidNames.Check(status, "NetUserGetInfo");
        try
        {
            var info = Marshal.PtrToStructure<USER_INFO_23>(buf);
            return new LocalAccountInfo(
                SidNames.PtrToString(info.usri23_name)!,
                new SecurityIdentifier(info.usri23_user_sid).Value,
                SidNames.PtrToString(info.usri23_full_name),
                SidNames.PtrToString(info.usri23_comment),
                (info.usri23_flags & UF_ACCOUNTDISABLE) != 0);
        }
        finally
        {
            _ = NetApiBufferFree(buf);
        }
    }

    public LocalAccountInfo? FindByName(string name) => List().FirstOrDefault(a => string.Equals(a.Name, name, StringComparison.OrdinalIgnoreCase));

    public LocalAccountInfo? FindBySid(string sid) => List().FirstOrDefault(a => string.Equals(a.Sid, sid, StringComparison.OrdinalIgnoreCase));

    public string Create(string name, string? fullName, string comment, SecretString password)
    {
        ArgumentNullException.ThrowIfNull(password);
        var pName = Marshal.StringToHGlobalUni(name);
        var pPassword = Marshal.StringToHGlobalUni(password.Reveal());
        var pComment = Marshal.StringToHGlobalUni(comment);
        try
        {
            var info = new USER_INFO_1
            {
                usri1_name = pName,
                usri1_password = pPassword,
                usri1_priv = USER_PRIV_USER,
                usri1_comment = pComment,
                usri1_flags = UF_SCRIPT | UF_NORMAL_ACCOUNT | UF_DONT_EXPIRE_PASSWD | UF_PASSWD_CANT_CHANGE,
            };
            SidNames.Check(NetUserAdd(null, 1, ref info, out _), "NetUserAdd");
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(pPassword);
            Marshal.FreeHGlobal(pName);
            Marshal.FreeHGlobal(pComment);
        }

        if (fullName is not null)
        {
            SetString(name, 1011, fullName);
        }

        return SidNames.SidOf(name) ?? throw new InvalidOperationException("created account has no SID");
    }

    public void Rename(string sid, string newName) => SetString(SidNames.NameOf(sid), 0, newName);

    public void SetDisabled(string sid, bool disabled)
    {
        var name = SidNames.NameOf(sid);
        SidNames.Check(NetUserGetInfo(null, name, 23, out var buf), "NetUserGetInfo");
        uint flags;
        try
        {
            flags = Marshal.PtrToStructure<USER_INFO_23>(buf).usri23_flags;
        }
        finally
        {
            _ = NetApiBufferFree(buf);
        }

        flags = disabled ? flags | UF_ACCOUNTDISABLE : flags & ~UF_ACCOUNTDISABLE;
        var p = Marshal.AllocHGlobal(sizeof(uint));
        try
        {
            Marshal.WriteInt32(p, unchecked((int)flags));
            SidNames.Check(NetUserSetInfo(null, name, 1008, p, out _), "NetUserSetInfo(1008)");
        }
        finally
        {
            Marshal.FreeHGlobal(p);
        }
    }

    public void SetFullName(string sid, string? fullName) => SetString(SidNames.NameOf(sid), 1011, fullName ?? string.Empty);

    public void SetComment(string sid, string comment) => SetString(SidNames.NameOf(sid), 1007, comment);

    public void SetPassword(string sid, SecretString password)
    {
        ArgumentNullException.ThrowIfNull(password);
        var name = SidNames.NameOf(sid);
        var pPassword = Marshal.StringToHGlobalUni(password.Reveal());
        var p = Marshal.AllocHGlobal(IntPtr.Size);
        try
        {
            Marshal.WriteIntPtr(p, pPassword);
            SidNames.Check(NetUserSetInfo(null, name, 1003, p, out _), "NetUserSetInfo(1003)");
        }
        finally
        {
            Marshal.FreeHGlobal(p);
            Marshal.ZeroFreeGlobalAllocUnicode(pPassword);
        }
    }

    public void Delete(string sid) => SidNames.Check(NetUserDel(null, SidNames.NameOf(sid)), "NetUserDel");

    public LocalAccountInfo GetBuiltinAdministrator()
        => List().FirstOrDefault(a => WellKnownSids.IsRid500(a.Sid)) ?? throw new InvalidOperationException("RID-500 account not found");

    /// <summary>Levels 0 (name), 1007 (comment), 1011 (full name): a single LPWSTR structure.</summary>
    private static void SetString(string user, uint level, string value)
    {
        var pValue = Marshal.StringToHGlobalUni(value);
        var p = Marshal.AllocHGlobal(IntPtr.Size);
        try
        {
            Marshal.WriteIntPtr(p, pValue);
            SidNames.Check(NetUserSetInfo(null, user, level, p, out _), $"NetUserSetInfo({level})");
        }
        finally
        {
            Marshal.FreeHGlobal(p);
            Marshal.FreeHGlobal(pValue);
        }
    }
}

/// <summary><see cref="ILocalGroups"/> over netapi32. Group names are resolved from SIDs on every call (they are localized).</summary>
public sealed class NetApiLocalGroups : ILocalGroups
{
    public IReadOnlyList<LocalGroupInfo> List()
    {
        var result = new List<LocalGroupInfo>();
        nuint resume = 0;
        int status;
        do
        {
            status = NetLocalGroupEnum(null, 1, out var buf, MAX_PREFERRED_LENGTH, out var read, out _, ref resume);
            if (status is not NERR_Success and not ERROR_MORE_DATA)
            {
                throw new Win32Exception(status, "NetLocalGroupEnum failed");
            }

            try
            {
                var size = Marshal.SizeOf<LOCALGROUP_INFO_1>();
                for (var i = 0; i < read; i++)
                {
                    var info = Marshal.PtrToStructure<LOCALGROUP_INFO_1>(buf + (i * size));
                    var name = SidNames.PtrToString(info.lgrpi1_name)!;
                    var sid = SidNames.SidOf(name) ?? SidNames.SidOf(name, "BUILTIN");
                    if (sid is not null)
                    {
                        result.Add(new LocalGroupInfo(name, sid, SidNames.PtrToString(info.lgrpi1_comment)));
                    }
                }
            }
            finally
            {
                if (buf != IntPtr.Zero)
                {
                    _ = NetApiBufferFree(buf);
                }
            }
        }
        while (status == ERROR_MORE_DATA);

        return result;
    }

    public LocalGroupInfo? FindBySid(string sid) => List().FirstOrDefault(g => string.Equals(g.Sid, sid, StringComparison.OrdinalIgnoreCase));

    public LocalGroupInfo? FindByName(string name) => List().FirstOrDefault(g => string.Equals(g.Name, name, StringComparison.OrdinalIgnoreCase));

    public string Create(string name, string comment)
    {
        var pName = Marshal.StringToHGlobalUni(name);
        var pComment = Marshal.StringToHGlobalUni(comment);
        try
        {
            var info = new LOCALGROUP_INFO_1 { lgrpi1_name = pName, lgrpi1_comment = pComment };
            SidNames.Check(NetLocalGroupAdd(null, 1, ref info, out _), "NetLocalGroupAdd");
        }
        finally
        {
            Marshal.FreeHGlobal(pName);
            Marshal.FreeHGlobal(pComment);
        }

        return SidNames.SidOf(name) ?? throw new InvalidOperationException("created group has no SID");
    }

    public void Delete(string sid) => SidNames.Check(NetLocalGroupDel(null, SidNames.NameOf(sid)), "NetLocalGroupDel");

    public IReadOnlyList<string> GetMemberSids(string groupSid)
    {
        var name = SidNames.NameOf(groupSid);
        var result = new List<string>();
        nuint resume = 0;
        int status;
        do
        {
            status = NetLocalGroupGetMembers(null, name, 0, out var buf, MAX_PREFERRED_LENGTH, out var read, out _, ref resume);
            if (status is not NERR_Success and not ERROR_MORE_DATA)
            {
                throw new Win32Exception(status, "NetLocalGroupGetMembers failed");
            }

            try
            {
                var size = Marshal.SizeOf<LOCALGROUP_MEMBERS_INFO_0>();
                for (var i = 0; i < read; i++)
                {
                    var info = Marshal.PtrToStructure<LOCALGROUP_MEMBERS_INFO_0>(buf + (i * size));
                    result.Add(new SecurityIdentifier(info.lgrmi0_sid).Value);
                }
            }
            finally
            {
                if (buf != IntPtr.Zero)
                {
                    _ = NetApiBufferFree(buf);
                }
            }
        }
        while (status == ERROR_MORE_DATA);

        return result;
    }

    public void AddMember(string groupSid, string memberSid) => ChangeMember(groupSid, memberSid, add: true);

    public void RemoveMember(string groupSid, string memberSid) => ChangeMember(groupSid, memberSid, add: false);

    private static void ChangeMember(string groupSid, string memberSid, bool add)
    {
        var name = SidNames.NameOf(groupSid);
        var sid = new SecurityIdentifier(memberSid);
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        var pSid = Marshal.AllocHGlobal(bytes.Length);
        try
        {
            Marshal.Copy(bytes, 0, pSid, bytes.Length);
            var info = new LOCALGROUP_MEMBERS_INFO_0 { lgrmi0_sid = pSid };
            var status = add ? NetLocalGroupAddMembers(null, name, 0, ref info, 1) : NetLocalGroupDelMembers(null, name, 0, ref info, 1);
            if (status is ERROR_MEMBER_IN_ALIAS or ERROR_MEMBER_NOT_IN_ALIAS)
            {
                return;
            }

            SidNames.Check(status, add ? "NetLocalGroupAddMembers" : "NetLocalGroupDelMembers");
        }
        finally
        {
            Marshal.FreeHGlobal(pSid);
        }
    }
}
