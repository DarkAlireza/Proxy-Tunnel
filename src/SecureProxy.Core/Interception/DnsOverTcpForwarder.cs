using System.Buffers.Binary;
using SecureProxy.Core.Models;
using SecureProxy.Core.Protocols;

namespace SecureProxy.Core.Interception;

/// <summary>
/// Converts intercepted UDP/53 DNS queries into RFC 1035 TCP/53 queries tunneled over the active upstream proxy.
/// </summary>
public sealed class DnsOverTcpForwarder
{
    public async Task<byte[]?> ForwardDnsQueryAsync(
        byte[] queryPayload,
        ProxyProfile profile,
        string? passwordPlaintext,
        string dnsServerIp,
        int timeoutMs,
        CancellationToken ct)
    {
        if (queryPayload.Length is < 12 or > 4096)
            return null;

        var client = UpstreamProxyFactory.GetClient(profile.Protocol);
        await using var stream = await client.ConnectAsync(
            profile,
            passwordPlaintext,
            dnsServerIp,
            53,
            isDomainName: false,
            Math.Min(timeoutMs, 5000),
            ct).ConfigureAwait(false);

        var framed = new byte[2 + queryPayload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)queryPayload.Length);
        Buffer.BlockCopy(queryPayload, 0, framed, 2, queryPayload.Length);

        await stream.WriteAsync(framed, ct).ConfigureAwait(false);

        var lenBuf = new byte[2];
        await stream.ReadExactlyAsync(lenBuf, ct).ConfigureAwait(false);
        int respLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
        if (respLen is < 12 or > 65535)
            return null;

        var respPayload = new byte[respLen];
        await stream.ReadExactlyAsync(respPayload, ct).ConfigureAwait(false);
        return respPayload;
    }
}
