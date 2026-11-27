using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace SecureProxy.Core.Security;

public enum IntegrityStatus
{
    NotInstalled,
    Verified,
    InvalidSignature,
    MissingFile
}

public sealed record IntegrityReport(
    IntegrityStatus Status,
    bool DllPresent,
    bool SysPresent,
    bool SysSignatureValid,
    string? DllSha256,
    string? SysSha256,
    string Summary);

/// <summary>
/// Verifies optional WinDivert 2.2 binaries via SHA-256 computation and Windows Authenticode WinVerifyTrust.
/// </summary>
public static class BinaryIntegrityChecker
{
    private static readonly Guid WinTrustActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;

    public static IntegrityReport VerifyWinDivert(string? baseDirectory = null)
    {
        var dir = string.IsNullOrWhiteSpace(baseDirectory) ? AppContext.BaseDirectory : baseDirectory;
        var dllPath = Path.Combine(dir, "WinDivert.dll");
        var sysPath = Path.Combine(dir, "WinDivert64.sys");

        var dllExists = File.Exists(dllPath);
        var sysExists = File.Exists(sysPath);

        if (!dllExists && !sysExists)
        {
            return new IntegrityReport(
                IntegrityStatus.NotInstalled,
                false,
                false,
                false,
                null,
                null,
                "Optional WinDivert driver not installed (Zero-Driver Secure Mode active).");
        }

        if (!dllExists || !sysExists)
        {
            return new IntegrityReport(
                IntegrityStatus.MissingFile,
                dllExists,
                sysExists,
                false,
                dllExists ? ComputeSha256(dllPath) : null,
                sysExists ? ComputeSha256(sysPath) : null,
                "Incomplete WinDivert installation: both WinDivert.dll and WinDivert64.sys are required.");
        }

        var dllHash = ComputeSha256(dllPath);
        var sysHash = ComputeSha256(sysPath);
        var sigValid = VerifyAuthenticodeSignature(sysPath);

        if (!sigValid)
        {
            return new IntegrityReport(
                IntegrityStatus.InvalidSignature,
                true,
                true,
                false,
                dllHash,
                sysHash,
                "WinDivert64.sys failed Windows Authenticode signature verification.");
        }

        return new IntegrityReport(
            IntegrityStatus.Verified,
            true,
            true,
            true,
            dllHash,
            sysHash,
            $"WinDivert verified (Authenticode valid, SYS SHA-256: {sysHash[..12]}...).");
    }

    public static string ComputeSha256(string filePath)
    {
        using var stream = File.OpenRead(filePath);
        var hash = SHA256.HashData(stream);
        return Convert.ToHexString(hash);
    }

    public static bool VerifyAuthenticodeSignature(string filePath)
    {
        if (!File.Exists(filePath)) return false;

        var fileInfo = new WinTrustFileInfo
        {
            cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            pcwszFilePath = Marshal.StringToCoTaskMemUni(filePath),
            hFile = IntPtr.Zero,
            pgKnownSubject = IntPtr.Zero
        };

        var fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

            var trustData = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_FILE,
                pFile = fileInfoPtr,
                dwStateAction = WTD_STATEACTION_VERIFY
            };

            var action = WinTrustActionGenericVerifyV2;
            var result = WinVerifyTrust(IntPtr.Zero, ref action, ref trustData);

            trustData.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(IntPtr.Zero, ref action, ref trustData);

            return result == 0;
        }
        finally
        {
            Marshal.FreeCoTaskMem(fileInfoPtr);
            Marshal.FreeCoTaskMem(fileInfo.pcwszFilePath);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, [In] ref Guid pgActionID, [In, Out] ref WinTrustData pWVTData);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }
}
