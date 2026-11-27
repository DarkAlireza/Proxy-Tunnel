using System.Net;
using System.Net.Sockets;
using SecureProxy.Core.Interception;
using SecureProxy.Core.Models;
using Xunit;

namespace SecureProxy.Tests;

public class TransparentRelaySecurityTests
{
    [Fact]
    public async Task TransparentTcpRelay_RejectsUnauthorizedLoopbackClients()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var nat = new NatTable();
        using var relay = new TransparentTcpRelay(nat);
        relay.UpdateUpstream(new ProxyProfile { Host = "127.0.0.1", Port = 1080 }, null, new AppSettings());
        relay.Start();

        using var rogue = new TcpClient();
        await rogue.ConnectAsync(IPAddress.Loopback, relay.Port4, cts.Token);
        using var stream = rogue.GetStream();

        var buf = new byte[64];
        try
        {
            int read = await stream.ReadAsync(buf, cts.Token);
            Assert.Equal(0, read);
        }
        catch (IOException)
        {
            // Expected connection reset (LingerState 0) for unauthorized loopback client
        }

        Assert.True(relay.BlockedLeaks >= 1);
    }
}
