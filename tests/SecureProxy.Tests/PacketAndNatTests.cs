using System.Buffers.Binary;
using System.Runtime.InteropServices;
using SecureProxy.Core.Interception;
using Xunit;

namespace SecureProxy.Tests;

public class PacketAndNatTests
{
    [Fact]
    public void WinDivertAddress_HasExactAbiSize80()
    {
        Assert.Equal(80, Marshal.SizeOf<WinDivertAddress>());
    }

    [Fact]
    public void PacketParser_ParsesRewritesAndBuildsRstAndDnsReply()
    {
        // Build minimal IPv4 TCP SYN packet
        var pkt = new byte[40];
        pkt[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), 40);
        pkt[9] = PacketParser.ProtoTcp;
        new byte[] { 10, 0, 0, 2 }.CopyTo(pkt, 12);
        new byte[] { 93, 184, 216, 34 }.CopyTo(pkt, 16);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), 54321);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), 443);
        pkt[32] = 0x50; // 20-byte TCP header
        pkt[33] = 0x02; // SYN

        Assert.True(PacketParser.TryParse(pkt, out var parsed));
        Assert.False(parsed.IsIPv6);
        Assert.Equal(54321, parsed.SrcPort);
        Assert.Equal(443, parsed.DstPort);
        Assert.True(parsed.IsTcpSynOnly);

        var rst = PacketParser.BuildTcpRstResponse(pkt, parsed);
        Assert.NotNull(rst);
        Assert.True(PacketParser.TryParse(rst!, out var parsedRst));
        Assert.Equal(443, parsedRst.SrcPort);
        Assert.Equal(54321, parsedRst.DstPort);
        Assert.Equal(0x14, parsedRst.TcpFlags);

        PacketParser.RewriteEndpoints(pkt, parsed, new byte[] { 127, 0, 0, 1 }, 54321, new byte[] { 127, 0, 0, 1 }, 10809);
        Assert.True(PacketParser.TryParse(pkt, out var rewritten));
        Assert.Equal(10809, rewritten.DstPort);
        Assert.Equal(new byte[] { 127, 0, 0, 1 }, PacketParser.GetDstIp(pkt, rewritten).ToArray());

        var dnsReply = PacketParser.BuildUdpDnsReplyPacket(false, new byte[] { 1, 1, 1, 1 }, 53, new byte[] { 10, 0, 0, 2 }, 55555, new byte[12]);
        Assert.True(PacketParser.TryParse(dnsReply, out var parsedDns));
        Assert.Equal(PacketParser.ProtoUdp, parsedDns.Protocol);
        Assert.Equal(53, parsedDns.SrcPort);
        Assert.Equal(55555, parsedDns.DstPort);
    }

    [Fact]
    public void NatTable_AuthorizesAndEvicts()
    {
        var nat = new NatTable();
        nat.RegisterOrUpdate(new NatEntry
        {
            IsIPv6 = false,
            OrigSrcIp = [192, 168, 1, 10],
            OrigSrcPort = 51234,
            OrigDstIp = [1, 1, 1, 1],
            OrigDstPort = 443,
            OrigIfIdx = 2,
            OrigSubIfIdx = 0,
            Pid = 1234,
            ProcessName = "test"
        });

        Assert.True(nat.TryAuthorizeClient(false, 51234, out var entry));
        Assert.Equal(1234, entry!.Pid);
        Assert.False(nat.TryAuthorizeClient(false, 9999, out _));
        Assert.Equal(1, nat.Count);

        nat.EvictExpired(TimeSpan.Zero);
        Assert.Equal(0, nat.Count);
    }
}
