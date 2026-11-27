using SecureProxy.Core.Models;

namespace SecureProxy.Core.Protocols;

public sealed record ProxyTestResult(
    bool Success,
    long LatencyMs,
    string Message);

public interface IUpstreamProxyClient
{
    Task<Stream> ConnectAsync(
        ProxyProfile profile,
        string? passwordPlaintext,
        string targetHost,
        int targetPort,
        bool isDomainName,
        int timeoutMs,
        CancellationToken cancellationToken);

    Task<ProxyTestResult> TestConnectionAsync(
        ProxyProfile profile,
        string? passwordPlaintext,
        int timeoutMs,
        CancellationToken cancellationToken);
}
