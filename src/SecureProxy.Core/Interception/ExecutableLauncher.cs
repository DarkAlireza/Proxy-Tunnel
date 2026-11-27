using System.Diagnostics;
using SecureProxy.Core.Security;

namespace SecureProxy.Core.Interception;

/// <summary>
/// Launches target executables safely without shell invocation, injecting loopback proxy
/// environment variables and Chromium proxy flags when appropriate.
/// </summary>
public static class ExecutableLauncher
{
    private static readonly HashSet<string> ChromiumExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe",
        "msedge.exe",
        "brave.exe",
        "vivaldi.exe",
        "opera.exe",
        "chromium.exe",
        "code.exe"
    };

    public static int Launch(string executablePath, string? arguments, int localProxyPort)
    {
        var normalized = InputValidator.NormalizeExecutablePath(executablePath);
        if (string.IsNullOrWhiteSpace(normalized) || !File.Exists(normalized))
            throw new FileNotFoundException("Target executable does not exist.", executablePath);

        var fileName = Path.GetFileName(normalized);
        var finalArgs = arguments?.Trim() ?? string.Empty;

        if (localProxyPort > 0 &&
            ChromiumExecutables.Contains(fileName) &&
            !finalArgs.Contains("--proxy-server", StringComparison.OrdinalIgnoreCase))
        {
            var proxyFlag = $"--proxy-server=\"http://127.0.0.1:{localProxyPort}\" --host-resolver-rules=\"MAP * ~NOTFOUND , EXCLUDE 127.0.0.1\"";
            finalArgs = string.IsNullOrEmpty(finalArgs) ? proxyFlag : $"{proxyFlag} {finalArgs}";
        }

        var psi = new ProcessStartInfo
        {
            FileName = normalized,
            Arguments = finalArgs,
            WorkingDirectory = Path.GetDirectoryName(normalized) ?? Environment.CurrentDirectory,
            UseShellExecute = false
        };

        if (localProxyPort > 0)
        {
            var httpProxy = $"http://127.0.0.1:{localProxyPort}";
            var socksProxy = $"socks5h://127.0.0.1:{localProxyPort}";
            psi.Environment["HTTP_PROXY"] = httpProxy;
            psi.Environment["HTTPS_PROXY"] = httpProxy;
            psi.Environment["http_proxy"] = httpProxy;
            psi.Environment["https_proxy"] = httpProxy;
            psi.Environment["ALL_PROXY"] = socksProxy;
            psi.Environment["all_proxy"] = socksProxy;
        }

        var proc = Process.Start(psi)
            ?? throw new InvalidOperationException($"Failed to start '{normalized}'.");
        return proc.Id;
    }
}
