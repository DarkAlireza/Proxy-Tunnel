using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecureProxy.Core.Models;

namespace SecureProxy.Core.Security;

/// <summary>
/// Persists application configuration atomically with restrictive user-only NTFS ACLs.
/// </summary>
public sealed class SecureConfigStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _configDirectory;
    private readonly string _configFilePath;
    private readonly object _ioLock = new();

    public string ConfigFilePath => _configFilePath;

    public SecureConfigStore(string? baseDirectory = null)
    {
        _configDirectory = string.IsNullOrWhiteSpace(baseDirectory)
            ? GetDefaultConfigDirectory()
            : baseDirectory;
        _configFilePath = Path.Combine(_configDirectory, "config.json");
    }

    public static string GetDefaultConfigDirectory()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(localAppData, "SecureProxy");
    }

    public AppSettings Load()
    {
        lock (_ioLock)
        {
            EnsureSecureDirectory(_configDirectory);
            if (!File.Exists(_configFilePath))
            {
                return new AppSettings();
            }

            try
            {
                var json = File.ReadAllText(_configFilePath);
                return JsonSerializer.Deserialize<AppSettings>(json, JsonOptions) ?? new AppSettings();
            }
            catch
            {
                return new AppSettings();
            }
        }
    }

    public void Save(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        lock (_ioLock)
        {
            EnsureSecureDirectory(_configDirectory);
            var json = JsonSerializer.Serialize(settings, JsonOptions);
            var tempPath = _configFilePath + ".tmp";
            File.WriteAllText(tempPath, json);
            CredentialProtector.ApplyUserOnlyFileAcl(tempPath);
            File.Move(tempPath, _configFilePath, overwrite: true);
            CredentialProtector.ApplyUserOnlyFileAcl(_configFilePath);
        }
    }

    public static void EnsureSecureDirectory(string directoryPath)
    {
        Directory.CreateDirectory(directoryPath);
        try
        {
            var dirInfo = new DirectoryInfo(directoryPath);
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            var currentUser = WindowsIdentity.GetCurrent().User;
            if (currentUser != null)
            {
                security.AddAccessRule(new FileSystemAccessRule(
                    currentUser,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            }
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            dirInfo.SetAccessControl(security);
        }
        catch
        {
            // Best-effort ACL tightening.
        }
    }
}
