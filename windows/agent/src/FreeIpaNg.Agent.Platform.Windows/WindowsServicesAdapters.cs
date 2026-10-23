using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using FreeIpaNg.Agent.Core.Abstractions;
using FreeIpaNg.Agent.Core.Common;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using static FreeIpaNg.Agent.Platform.Windows.Native.NativeMethods;

namespace FreeIpaNg.Agent.Platform.Windows;

/// <summary>
/// BitLocker numerical-password protectors through WMI <c>Win32_EncryptableVolume</c> (design §10.4).
/// Runs as LocalSystem; <b>[VERIFY T-17]</b>.
/// </summary>
public sealed class WmiBitLocker : IBitLocker
{
    private const string Namespace = @"root\CIMV2\Security\MicrosoftVolumeEncryption";
    private const uint NumericalPassword = 3;

    public IReadOnlyList<BitLockerProtector> GetNumericalPasswordProtectors()
    {
        var result = new List<BitLockerProtector>();
        var scope = new ManagementScope(Namespace);
        try
        {
            scope.Connect();
        }
        catch (ManagementException)
        {
            // BitLocker WMI provider absent (e.g. Server without the feature).
            return result;
        }

        using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT DeviceID, DriveLetter, ProtectionStatus FROM Win32_EncryptableVolume"));
        foreach (ManagementObject volume in searcher.Get())
        {
            using (volume)
            {
                var ids = GetProtectorIds(volume);
                var status = Convert.ToUInt32(volume["ProtectionStatus"] ?? 0u, System.Globalization.CultureInfo.InvariantCulture);
                if (status == 0 && ids.Count == 0)
                {
                    continue;
                }

                foreach (var id in ids)
                {
                    using var inParams = volume.GetMethodParameters("GetKeyProtectorNumericalPassword");
                    inParams["VolumeKeyProtectorID"] = id;
                    using var outParams = volume.InvokeMethod("GetKeyProtectorNumericalPassword", inParams, null);
                    if (outParams?["NumericalPassword"] is string pw && pw.Length > 0)
                    {
                        result.Add(new BitLockerProtector((string)volume["DeviceID"], (string?)volume["DriveLetter"] ?? string.Empty, id, new SecretString(pw)));
                    }
                }
            }
        }

        return result;
    }

    private static List<string> GetProtectorIds(ManagementObject volume)
    {
        using var inParams = volume.GetMethodParameters("GetKeyProtectors");
        inParams["KeyProtectorType"] = NumericalPassword;
        using var outParams = volume.InvokeMethod("GetKeyProtectors", inParams, null);
        return outParams?["VolumeKeyProtectorID"] is string[] ids ? [.. ids] : [];
    }
}

/// <summary>
/// Authenticode verification with <c>WinVerifyTrust(WINTRUST_ACTION_GENERIC_VERIFY_V2)</c>; the signer leaf is taken
/// from the same verification state (<c>WTHelperGetProvSignerFromChain</c>), so the pinned certificate is the one
/// that was verified. <b>[VERIFY T-16]</b>
/// </summary>
public sealed class WinTrustCodeSignatureVerifier : ICodeSignatureVerifier
{
    public CodeSignatureResult Verify(string filePath)
    {
        var pPath = Marshal.StringToHGlobalUni(filePath);
        var fileInfo = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = pPath };
        var pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        Marshal.StructureToPtr(fileInfo, pFile, false);
        var data = new WINTRUST_DATA
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
            dwUIChoice = WTD_UI_NONE,
            fdwRevocationChecks = WTD_REVOKE_NONE,
            dwUnionChoice = WTD_CHOICE_FILE,
            pFile = pFile,
            dwStateAction = WTD_STATEACTION_VERIFY,
        };
        var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        try
        {
            var hr = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            if (hr != 0)
            {
                return new CodeSignatureResult(false, null, null, "WinVerifyTrust 0x" + hr.ToString("X8", System.Globalization.CultureInfo.InvariantCulture));
            }

            var provData = WTHelperProvDataFromStateData(data.hWVTStateData);
            var signer = provData == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvSignerFromChain(provData, 0, false, 0);
            if (signer == IntPtr.Zero)
            {
                return new CodeSignatureResult(false, null, null, "no signer");
            }

            // CRYPT_PROVIDER_SGNR: cbStruct(4) FILETIME(8) csCertChain(4) pasCertChain(ptr); CRYPT_PROVIDER_CERT: cbStruct(4)+pad, pCert(ptr).
            var chain = Marshal.ReadIntPtr(signer, 16);
            var pCert = chain == IntPtr.Zero ? IntPtr.Zero : Marshal.ReadIntPtr(chain, IntPtr.Size);
            if (pCert == IntPtr.Zero)
            {
                return new CodeSignatureResult(false, null, null, "no signer certificate");
            }

            using var cert = new X509Certificate2(pCert);
            var sha = Convert.ToHexStringLower(cert.GetCertHash(HashAlgorithmName.SHA256));
            return new CodeSignatureResult(true, sha, cert.Subject, null);
        }
        finally
        {
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            _ = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            Marshal.FreeHGlobal(pFile);
            Marshal.FreeHGlobal(pPath);
        }
    }
}

/// <summary><c>HKLM\SOFTWARE\FreeIPA-ng\Agent\Bootstrap</c> written by the MSI (design §13.15).</summary>
public sealed class RegistryBootstrapSource : IBootstrapSource
{
    public const string AgentKey = @"SOFTWARE\FreeIPA-ng\Agent";
    public const string BootstrapKey = AgentKey + @"\Bootstrap";

    /// <summary>The values deleted once moved into DPAPI state (the non-secret settings stay for diagnostics).</summary>
    private static readonly string[] SecretValueNames = ["ENROLL_TOKEN", "ENROLL_OTP", "ENROLL_TOKEN_FILE"];

    public BootstrapSettings? Read()
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var k = hklm.OpenSubKey(BootstrapKey);
        if (k is null)
        {
            return null;
        }

        string? S(string name) => k.GetValue(name) is string v && v.Length > 0 ? v.Trim() : null;
        var token = S("ENROLL_TOKEN");
        var otp = S("ENROLL_OTP");
        return new BootstrapSettings
        {
            EnrollUrl = S("ENROLL_URL"),
            EnrollToken = token is null ? null : new SecretString(token),
            EnrollTokenFile = S("ENROLL_TOKEN_FILE"),
            EnrollOtp = otp is null ? null : new SecretString(otp),
            CaSha256 = S("CA_SHA256"),
            Domain = S("DOMAIN"),
            RebootPolicy = S("REBOOT_POLICY"),
        };
    }

    public void DeleteSecrets()
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var k = hklm.OpenSubKey(BootstrapKey, writable: true);
        if (k is null)
        {
            return;
        }

        foreach (var name in SecretValueNames)
        {
            k.DeleteValue(name, throwOnMissingValue: false);
        }
    }

    public IReadOnlyList<string> GetPublisherPins()
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var k = hklm.OpenSubKey(AgentKey);
        return k?.GetValue("PublisherThumbprints") switch
        {
            string s => s.Split([';', ',', ' '], StringSplitOptions.RemoveEmptyEntries),
            string[] a => a,
            _ => [],
        };
    }
}

/// <summary>Event Log <c>FreeIPA-ng</c> / source <c>fng-agent</c> via Microsoft.Extensions.Logging.EventLog (Appendix B).</summary>
public sealed class EventLogSink : IEventSink
{
    private readonly ILogger _logger;

    public EventLogSink(ILogger<EventLogSink> logger)
    {
        _logger = logger;
    }

    public void Write(AgentEvent agentEvent)
    {
        ArgumentNullException.ThrowIfNull(agentEvent);
        var level = agentEvent.Level switch
        {
            AgentEventLevel.Error => LogLevel.Error,
            AgentEventLevel.Warning => LogLevel.Warning,
            _ => LogLevel.Information,
        };
        _logger.Log(level, new EventId(agentEvent.Id), "{Message}", agentEvent.Message);
    }
}
