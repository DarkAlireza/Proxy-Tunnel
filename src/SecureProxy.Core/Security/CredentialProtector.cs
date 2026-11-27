using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace SecureProxy.Core.Security;

/// <summary>
/// Encrypts and decrypts proxy credentials using Windows DPAPI (CurrentUser)
/// combined with application-specific entropy and a per-user random salt file.
/// </summary>
public sealed class CredentialProtector
{
    private static readonly byte[] AppEntropyPrefix = "SecureProxy.DPAPI.Entropy.v1|"u8.ToArray();
    private readonly string _entropyFilePath;
    private readonly byte[]? _explicitEntropy;
    private readonly object _lock = new();

    public CredentialProtector(string? baseDirectory = null)
    {
        var dir = string.IsNullOrWhiteSpace(baseDirectory)
            ? SecureConfigStore.GetDefaultConfigDirectory()
            : baseDirectory;
        _entropyFilePath = Path.Combine(dir, "entropy.bin");
    }

    public CredentialProtector(byte[] explicitEntropy)
    {
        _entropyFilePath = string.Empty;
        _explicitEntropy = explicitEntropy.ToArray();
    }

    public string? Protect(string? plaintext)
    {
        if (string.IsNullOrEmpty(plaintext))
        {
            return null;
        }

        byte[]? plainBytes = null;
        byte[]? entropy = null;
        try
        {
            plainBytes = Encoding.UTF8.GetBytes(plaintext);
            entropy = GetCombinedEntropy();
            var protectedBytes = ProtectedData.Protect(plainBytes, entropy, DataProtectionScope.CurrentUser);
            return Convert.ToBase64String(protectedBytes);
        }
        finally
        {
            if (plainBytes != null) CryptographicOperations.ZeroMemory(plainBytes);
            if (entropy != null) CryptographicOperations.ZeroMemory(entropy);
        }
    }

    public string? Unprotect(string? base64Ciphertext)
    {
        if (string.IsNullOrWhiteSpace(base64Ciphertext))
        {
            return null;
        }

        byte[]? cipherBytes = null;
        byte[]? plainBytes = null;
        byte[]? entropy = null;
        try
        {
            cipherBytes = Convert.FromBase64String(base64Ciphertext);
            entropy = GetCombinedEntropy();
            plainBytes = ProtectedData.Unprotect(cipherBytes, entropy, DataProtectionScope.CurrentUser);
            return Encoding.UTF8.GetString(plainBytes);
        }
        finally
        {
            if (plainBytes != null) CryptographicOperations.ZeroMemory(plainBytes);
            if (entropy != null) CryptographicOperations.ZeroMemory(entropy);
        }
    }

    private byte[] GetCombinedEntropy()
    {
        if (_explicitEntropy != null)
        {
            var combined = new byte[AppEntropyPrefix.Length + _explicitEntropy.Length];
            Buffer.BlockCopy(AppEntropyPrefix, 0, combined, 0, AppEntropyPrefix.Length);
            Buffer.BlockCopy(_explicitEntropy, 0, combined, AppEntropyPrefix.Length, _explicitEntropy.Length);
            return combined;
        }

        lock (_lock)
        {
            var dir = Path.GetDirectoryName(_entropyFilePath)!;
            SecureConfigStore.EnsureSecureDirectory(dir);

            byte[] salt;
            if (File.Exists(_entropyFilePath))
            {
                salt = File.ReadAllBytes(_entropyFilePath);
                if (salt.Length < 32)
                {
                    salt = GenerateAndSaveSalt();
                }
            }
            else
            {
                salt = GenerateAndSaveSalt();
            }

            try
            {
                var combined = new byte[AppEntropyPrefix.Length + salt.Length];
                Buffer.BlockCopy(AppEntropyPrefix, 0, combined, 0, AppEntropyPrefix.Length);
                Buffer.BlockCopy(salt, 0, combined, AppEntropyPrefix.Length, salt.Length);
                return combined;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(salt);
            }
        }
    }

    private byte[] GenerateAndSaveSalt()
    {
        var salt = RandomNumberGenerator.GetBytes(32);
        var tempPath = _entropyFilePath + ".tmp";
        File.WriteAllBytes(tempPath, salt);
        ApplyUserOnlyFileAcl(tempPath);
        File.Move(tempPath, _entropyFilePath, overwrite: true);
        ApplyUserOnlyFileAcl(_entropyFilePath);
        return salt;
    }

    internal static void ApplyUserOnlyFileAcl(string filePath)
    {
        try
        {
            var fileInfo = new FileInfo(filePath);
            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            var currentUser = WindowsIdentity.GetCurrent().User;
            if (currentUser != null)
            {
                security.AddAccessRule(new FileSystemAccessRule(currentUser, FileSystemRights.FullControl, AccessControlType.Allow));
            }
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl,
                AccessControlType.Allow));

            fileInfo.SetAccessControl(security);
        }
        catch
        {
            // Best-effort ACL tightening when running in restricted environments.
        }
    }
}
