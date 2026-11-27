using System.Security.Cryptography;
using SecureProxy.Core.Models;
using SecureProxy.Core.Security;
using Xunit;

namespace SecureProxy.Tests;

public class CredentialProtectorTests
{
    [Fact]
    public void ProtectAndUnprotect_RoundTripsSecret_AndNeverStoresPlaintext()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "SecureProxyTests_" + Guid.NewGuid().ToString("N"));
        try
        {
            var protector = new CredentialProtector(tempDir);
            const string secret = "SuperSecretP@ssw0rd!#123";

            var encrypted = protector.Protect(secret);
            Assert.NotNull(encrypted);
            Assert.NotEqual(secret, encrypted);
            Assert.DoesNotContain(secret, encrypted, StringComparison.Ordinal);

            var decrypted = protector.Unprotect(encrypted);
            Assert.Equal(secret, decrypted);

            // Tampering with ciphertext must fail authentication
            var bytes = Convert.FromBase64String(encrypted!);
            bytes[^1] ^= 0xFF;
            var tampered = Convert.ToBase64String(bytes);
            Assert.ThrowsAny<CryptographicException>(() => protector.Unprotect(tampered));

            // Config store never writes plaintext secret on disk
            var store = new SecureConfigStore(tempDir);
            var settings = new AppSettings
            {
                Profiles =
                [
                    new ProxyProfile
                    {
                        Name = "Test",
                        Host = "127.0.0.1",
                        Port = 1080,
                        Username = "alice",
                        EncryptedPassword = encrypted,
                        IsActive = true
                    }
                ]
            };
            store.Save(settings);

            var diskText = File.ReadAllText(store.ConfigFilePath);
            Assert.DoesNotContain(secret, diskText, StringComparison.Ordinal);

            var loaded = store.Load();
            Assert.Single(loaded.Profiles);
            Assert.Equal(encrypted, loaded.Profiles[0].EncryptedPassword);
            Assert.Equal(secret, protector.Unprotect(loaded.Profiles[0].EncryptedPassword));
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }
}
