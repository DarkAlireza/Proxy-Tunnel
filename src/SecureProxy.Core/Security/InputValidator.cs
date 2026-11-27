using System.Net;
using System.Net.Sockets;

namespace SecureProxy.Core.Security;

public static class InputValidator
{
    public static bool IsValidHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return false;
        if (host.Length > 255) return false;

        foreach (var ch in host)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch))
                return false;
        }

        // Reject header/delimiter characters
        if (host.IndexOfAny(['/', '\\', '?', '#', '@']) >= 0)
            return false;

        if (IPAddress.TryParse(host, out _))
            return true;

        return Uri.CheckHostName(host) == UriHostNameType.Dns;
    }

    public static bool IsValidPort(int port) => port is >= 1 and <= 65535;

    public static bool IsValidIPv4(string? ip) =>
        !string.IsNullOrWhiteSpace(ip) &&
        IPAddress.TryParse(ip, out var parsed) &&
        parsed.AddressFamily == AddressFamily.InterNetwork;

    public static string FormatHostPort(string host, int port)
    {
        if (!IsValidHost(host))
            throw new ArgumentException("Invalid target host.", nameof(host));
        if (!IsValidPort(port))
            throw new ArgumentOutOfRangeException(nameof(port), "Port must be between 1 and 65535.");

        if (IPAddress.TryParse(host, out var ip) && ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return $"[{ip}]:{port}";
        }
        return $"{host}:{port}";
    }

    public static string? NormalizeExecutablePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        try
        {
            return Path.GetFullPath(path.Trim().Trim('"'));
        }
        catch
        {
            return null;
        }
    }
}
