using SecureProxy.Core.Models;

namespace SecureProxy.Core.Protocols;

public static class UpstreamProxyFactory
{
    private static readonly Socks5ProxyClient Socks5Client = new();
    private static readonly HttpConnectProxyClient HttpClient = new();
    private static readonly ShadowsocksProxyClient ShadowsocksClient = new();

    public static IUpstreamProxyClient GetClient(ProxyProtocol protocol) => protocol switch
    {
        ProxyProtocol.Socks5 => Socks5Client,
        ProxyProtocol.Http => HttpClient,
        ProxyProtocol.Https => HttpClient,
        ProxyProtocol.Shadowsocks => ShadowsocksClient,
        _ => throw new NotSupportedException($"Unsupported proxy protocol: {protocol}")
    };
}
