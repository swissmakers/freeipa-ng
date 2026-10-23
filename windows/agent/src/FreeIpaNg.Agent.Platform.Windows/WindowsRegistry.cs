using System.Collections.Concurrent;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using FreeIpaNg.Agent.Core.Abstractions;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using static FreeIpaNg.Agent.Platform.Windows.Native.NativeMethods;

namespace FreeIpaNg.Agent.Platform.Windows;

internal static class RegistryConvert
{
    public static RegistryValue? Read(RegistryKey key, string name)
    {
        var raw = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        if (raw is null)
        {
            return null;
        }

        return key.GetValueKind(name) switch
        {
            RegistryValueKind.String => RegistryValue.Sz((string)raw),
            RegistryValueKind.ExpandString => RegistryValue.ExpandSz((string)raw),
            RegistryValueKind.MultiString => RegistryValue.MultiSz((string[])raw),
            RegistryValueKind.DWord => RegistryValue.DWord(unchecked((uint)(int)raw)),
            RegistryValueKind.QWord => RegistryValue.QWord(unchecked((ulong)(long)raw)),
            RegistryValueKind.Binary => RegistryValue.Binary((byte[])raw),
            _ => RegistryValue.None(),
        };
    }

    public static void Write(RegistryKey key, string name, RegistryValue value)
    {
        switch (value.Kind)
        {
            case RegValueKind.Sz:
                key.SetValue(name, value.AsString(), RegistryValueKind.String);
                break;
            case RegValueKind.ExpandSz:
                key.SetValue(name, value.AsString(), RegistryValueKind.ExpandString);
                break;
            case RegValueKind.MultiSz:
                key.SetValue(name, value.AsMultiSz(), RegistryValueKind.MultiString);
                break;
            case RegValueKind.DWord:
                key.SetValue(name, unchecked((int)value.AsDWord()), RegistryValueKind.DWord);
                break;
            case RegValueKind.QWord:
                key.SetValue(name, unchecked((long)value.AsQWord()), RegistryValueKind.QWord);
                break;
            case RegValueKind.Binary:
                key.SetValue(name, value.AsBinary(), RegistryValueKind.Binary);
                break;
            default:
                key.SetValue(name, Array.Empty<byte>(), RegistryValueKind.None);
                break;
        }
    }
}

/// <summary>Live HKLM and <c>HKU\&lt;SID&gt;</c> (64-bit view).</summary>
public sealed class WindowsLiveRegistry : IMachineRegistry, IUserHiveWriter
{
    private static RegistryKey Root(string? sid)
    {
        if (sid is null)
        {
            return RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        }

        var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64);
        var hive = users.OpenSubKey(sid, writable: true);
        users.Dispose();
        return hive ?? throw new InvalidOperationException("user hive is not loaded");
    }

    public bool IsHiveLoaded(string sid)
    {
        using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64);
        using var hive = users.OpenSubKey(sid);
        return hive is not null;
    }

    public RegistryValue? Read(string? sid, string key, string name)
    {
        using var root = Root(sid);
        using var k = root.OpenSubKey(key);
        return k is null ? null : RegistryConvert.Read(k, name);
    }

    public void Write(string? sid, string key, string name, RegistryValue value)
    {
        using var root = Root(sid);
        using var k = root.CreateSubKey(key, writable: true);
        RegistryConvert.Write(k, name, value);
    }

    public bool DeleteValue(string? sid, string key, string name)
    {
        using var root = Root(sid);
        using var k = root.OpenSubKey(key, writable: true);
        if (k?.GetValue(name) is null && k?.GetValueNames().Contains(name, StringComparer.OrdinalIgnoreCase) != true)
        {
            return false;
        }

        k.DeleteValue(name, throwOnMissingValue: false);
        return true;
    }

    public IReadOnlyDictionary<string, RegistryValue> ReadAll(string? sid, string key)
    {
        using var root = Root(sid);
        using var k = root.OpenSubKey(key);
        var result = new Dictionary<string, RegistryValue>(StringComparer.OrdinalIgnoreCase);
        if (k is null)
        {
            return result;
        }

        foreach (var n in k.GetValueNames())
        {
            if (RegistryConvert.Read(k, n) is { } v)
            {
                result[n] = v;
            }
        }

        return result;
    }

    public bool KeyExists(string? sid, string key)
    {
        using var root = Root(sid);
        using var k = root.OpenSubKey(key);
        return k is not null;
    }

    public void CreateKey(string? sid, string key)
    {
        using var root = Root(sid);
        using var k = root.CreateSubKey(key, writable: true);
    }

    public void DeleteKeyTree(string? sid, string key)
    {
        using var root = Root(sid);
        root.DeleteSubKeyTree(key, throwOnMissingSubKey: false);
    }
}

/// <summary>COM <c>IGroupPolicyObject</c> (gpedit.h). GUIDs and the vtable order are <b>[VERIFY T-12]</b>.</summary>
[ComImport]
[Guid("EA502723-A23D-11D1-A7D3-0000F87571E3")]
[InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IGroupPolicyObject
{
    void New([MarshalAs(UnmanagedType.LPWStr)] string domainName, [MarshalAs(UnmanagedType.LPWStr)] string displayName, uint flags);

    void OpenDSGPO([MarshalAs(UnmanagedType.LPWStr)] string path, uint flags);

    void OpenLocalMachineGPO(uint flags);

    void OpenRemoteMachineGPO([MarshalAs(UnmanagedType.LPWStr)] string computerName, uint flags);

    void Save([MarshalAs(UnmanagedType.Bool)] bool machine, [MarshalAs(UnmanagedType.Bool)] bool add,
        [MarshalAs(UnmanagedType.LPStruct)] Guid extension, [MarshalAs(UnmanagedType.LPStruct)] Guid app);

    void Delete();

    void GetName([MarshalAs(UnmanagedType.LPWStr)] StringBuilder name, int maxLength);

    void GetDisplayName([MarshalAs(UnmanagedType.LPWStr)] StringBuilder name, int maxLength);

    void SetDisplayName([MarshalAs(UnmanagedType.LPWStr)] string name);

    void GetPath([MarshalAs(UnmanagedType.LPWStr)] StringBuilder path, int maxPath);

    void GetDSPath(uint section, [MarshalAs(UnmanagedType.LPWStr)] StringBuilder path, int maxPath);

    void GetFileSysPath(uint section, [MarshalAs(UnmanagedType.LPWStr)] StringBuilder path, int maxPath);

    [PreserveSig]
    int GetRegistryKey(uint section, out IntPtr key);

    uint GetOptions();

    void SetOptions(uint options, uint mask);

    void GetGpoType(out IntPtr gpoType);

    void GetMachineName([MarshalAs(UnmanagedType.LPWStr)] StringBuilder name, int maxLength);

    uint GetPropertySheetPages(out IntPtr pages);
}

[ComImport]
[Guid("EA502722-A23D-11D1-A7D3-0000F87571E3")]
internal class GroupPolicyObjectClass
{
}

/// <summary>Runs work on one STA thread (COM <c>IGroupPolicyObject</c> requires STA).</summary>
internal sealed class StaWorker : IDisposable
{
    private readonly BlockingCollection<Action> _queue = new();
    private readonly Thread _thread;

    public StaWorker()
    {
        _thread = new Thread(() =>
        {
            foreach (var work in _queue.GetConsumingEnumerable())
            {
                work();
            }
        })
        {
            IsBackground = true,
            Name = "fng-agent-lgpo",
        };
        _thread.SetApartmentState(ApartmentState.STA);
        _thread.Start();
    }

    public T Invoke<T>(Func<T> func)
    {
        T result = default!;
        Exception? error = null;
        using var done = new ManualResetEventSlim(false);
        _queue.Add(() =>
        {
            try
            {
                result = func();
            }
#pragma warning disable CA1031 // The exception is rethrown on the calling thread.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                error = ex;
            }
            finally
            {
                done.Set();
            }
        });
        done.Wait();
        if (error is not null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(error).Throw();
        }

        return result;
    }

    public void Invoke(Action action) => Invoke(() =>
    {
        action();
        return 0;
    });

    public void Dispose()
    {
        _queue.CompleteAdding();
        _thread.Join(TimeSpan.FromSeconds(10));
        _queue.Dispose();
    }
}

/// <summary>
/// The machine section of the local GPO through <c>IGroupPolicyObject</c> (design §13.10): open with
/// <c>GPO_OPEN_LOAD_REGISTRY</c>, edit the registry key of <c>GPO_SECTION_MACHINE</c>, then <c>Save</c> once and
/// <c>RefreshPolicyEx(TRUE, RP_FORCE)</c>.
/// </summary>
public sealed class LgpoRegistryPolicyStore : IRegistryPolicyStore
{
    public static readonly Guid RegistryExtensionGuid = new("35378EAC-683F-11D2-A89A-00C04FBBCFA2");
    public static readonly Guid MachineSnapinGuid = new("0F6B957D-509E-11D1-A7CC-0000F87571E3");
    private const uint GpoOpenLoadRegistry = 0x00000001;
    private const uint GpoSectionMachine = 2;

    public IRegistryPolicySession OpenMachine() => new Session();

    private sealed class Session : IRegistryPolicySession
    {
        private readonly StaWorker _sta = new();
        private readonly IGroupPolicyObject _gpo;
        private RegistryKey? _root;
        private bool _dirty;

        public Session()
        {
            _gpo = _sta.Invoke(() =>
            {
                var gpo = (IGroupPolicyObject)new GroupPolicyObjectClass();
                gpo.OpenLocalMachineGPO(GpoOpenLoadRegistry);
                return gpo;
            });
        }

        private RegistryKey Root()
        {
            if (_root is not null)
            {
                return _root;
            }

            var hr = _gpo.GetRegistryKey(GpoSectionMachine, out var hkey);
            if (hr != 0)
            {
                Marshal.ThrowExceptionForHR(hr);
            }

            _root = RegistryKey.FromHandle(new SafeRegistryHandle(hkey, ownsHandle: true));
            return _root;
        }

        public RegistryValue? GetValue(string key, string name) => _sta.Invoke(() =>
        {
            using var k = Root().OpenSubKey(key);
            return k is null ? null : RegistryConvert.Read(k, name);
        });

        public IReadOnlyList<string> GetValueNames(string key) => _sta.Invoke<IReadOnlyList<string>>(() =>
        {
            using var k = Root().OpenSubKey(key);
            return k?.GetValueNames() ?? [];
        });

        public void SetValue(string key, string name, RegistryValue value) => _sta.Invoke(() =>
        {
            using var k = Root().CreateSubKey(key, writable: true);
            RegistryConvert.Write(k, name, value);
            _dirty = true;
        });

        public void DeleteValue(string key, string name) => _sta.Invoke(() =>
        {
            using var k = Root().OpenSubKey(key, writable: true);
            if (k is not null && k.GetValueNames().Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                k.DeleteValue(name, throwOnMissingValue: false);
                _dirty = true;
            }
        });

        public void CreateKey(string key) => _sta.Invoke(() =>
        {
            using var k = Root().CreateSubKey(key, writable: true);
            _dirty = true;
        });

        public bool KeyExists(string key) => _sta.Invoke(() =>
        {
            using var k = Root().OpenSubKey(key);
            return k is not null;
        });

        public void DeleteKeyIfEmpty(string key) => _sta.Invoke(() =>
        {
            using (var k = Root().OpenSubKey(key))
            {
                if (k is null || k.ValueCount > 0 || k.SubKeyCount > 0)
                {
                    return;
                }
            }

            Root().DeleteSubKey(key, throwOnMissingSubKey: false);
            _dirty = true;
        });

        public void Save() => _sta.Invoke(() =>
        {
            if (!_dirty)
            {
                return;
            }

            // The registry key must be closed before Save serializes Registry.pol.
            _root?.Dispose();
            _root = null;
            _gpo.Save(true, true, RegistryExtensionGuid, MachineSnapinGuid);
            _dirty = false;
            if (!RefreshPolicyEx(true, RP_FORCE))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "RefreshPolicyEx failed");
            }
        });

        public void Dispose()
        {
            _sta.Invoke(() =>
            {
                _root?.Dispose();
                Marshal.FinalReleaseComObject(_gpo);
            });
            _sta.Dispose();
        }
    }
}
