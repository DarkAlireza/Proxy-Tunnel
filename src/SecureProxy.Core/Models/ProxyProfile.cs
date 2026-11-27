using System.Text.Json.Serialization;

namespace SecureProxy.Core.Models;

public enum ProxyProtocol
{
    Socks5,
    Http,
    Https,
    Shadowsocks
}

public enum ShadowsocksCipher
{
    Aes256Gcm,
    Aes128Gcm,
    ChaCha20Poly1305
}

public sealed class ProxyProfile
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "New Proxy";
    public ProxyProtocol Protocol { get; set; } = ProxyProtocol.Socks5;
    public string Host { get; set; } = "127.0.0.1";
    public int Port { get; set; } = 1080;
    public string? Username { get; set; }

    /// <summary>
    /// Base64-encoded Windows DPAPI (CurrentUser) encrypted UTF-8 password/key.
    /// Never stored or serialized in plaintext.
    /// </summary>
    public string? EncryptedPassword { get; set; }

    public ShadowsocksCipher ShadowsocksCipher { get; set; } = ShadowsocksCipher.Aes256Gcm;
    public bool StrictTlsValidation { get; set; } = true;
    public bool IsActive { get; set; }

    [JsonIgnore]
    public bool HasStoredSecret => !string.IsNullOrEmpty(EncryptedPassword);

    [JsonIgnore]
    public string DisplaySummary
    {
        get
        {
            var proto = Protocol switch
            {
                ProxyProtocol.Socks5 => "SOCKS5",
                ProxyProtocol.Http => "HTTP",
                ProxyProtocol.Https => "HTTPS (TLS)",
                ProxyProtocol.Shadowsocks => $"SS ({ShadowsocksCipherName(ShadowsocksCipher)})",
                _ => Protocol.ToString()
            };
            var auth = Protocol == ProxyProtocol.Shadowsocks
                ? (HasStoredSecret ? "Key Set" : "No Key")
                : (!string.IsNullOrWhiteSpace(Username) ? $"User: {Username}" : (HasStoredSecret ? "Auth Set" : "No Auth"));
            return $"{proto} • {Host}:{Port} • {auth}";
        }
    }

    public static string ShadowsocksCipherName(ShadowsocksCipher cipher) => cipher switch
    {
        ShadowsocksCipher.Aes256Gcm => "aes-256-gcm",
        ShadowsocksCipher.Aes128Gcm => "aes-128-gcm",
        ShadowsocksCipher.ChaCha20Poly1305 => "chacha20-poly1305",
        _ => "aes-256-gcm"
    };

    public ProxyProfile Clone() => new()
    {
        Id = Id,
        Name = Name,
        Protocol = Protocol,
        Host = Host,
        Port = Port,
        Username = Username,
        EncryptedPassword = EncryptedPassword,
        ShadowsocksCipher = ShadowsocksCipher,
        StrictTlsValidation = StrictTlsValidation,
        IsActive = IsActive
    };
}
