using System.Buffers.Binary;
using System.Text;
using SecureProxy.Core.Protocols;
using Xunit;

namespace SecureProxy.Tests;

public class TlsSniParserTests
{
    [Fact]
    public void TryExtractSni_ValidClientHello_ExtractsHostname()
    {
        var hello = BuildClientHelloWithSni("api.github.com");
        Assert.True(TlsSniParser.TryExtractSni(hello, out var host));
        Assert.Equal("api.github.com", host);
    }

    [Fact]
    public void TryExtractSni_TruncatedOrCorrupt_ReturnsFalseSafely()
    {
        Assert.False(TlsSniParser.TryExtractSni(ReadOnlySpan<byte>.Empty, out _));
        Assert.False(TlsSniParser.TryExtractSni(new byte[] { 0x16, 0x03, 0x01, 0x00, 0x10 }, out _));

        var valid = BuildClientHelloWithSni("example.org");
        for (int len = 1; len < valid.Length; len++)
        {
            TlsSniParser.TryExtractSni(valid.AsSpan(0, len), out _);
        }
    }

    private static byte[] BuildClientHelloWithSni(string sni)
    {
        var hostBytes = Encoding.ASCII.GetBytes(sni);
        // server_name extension body: list_len(2) + type(1) + name_len(2) + hostBytes
        var sniBody = new byte[5 + hostBytes.Length];
        BinaryPrimitives.WriteUInt16BigEndian(sniBody.AsSpan(0, 2), (ushort)(3 + hostBytes.Length));
        sniBody[2] = 0x00;
        BinaryPrimitives.WriteUInt16BigEndian(sniBody.AsSpan(3, 2), (ushort)hostBytes.Length);
        hostBytes.CopyTo(sniBody, 5);

        // extension header: type(2) + len(2) + sniBody
        var ext = new byte[4 + sniBody.Length];
        BinaryPrimitives.WriteUInt16BigEndian(ext.AsSpan(0, 2), 0x0000);
        BinaryPrimitives.WriteUInt16BigEndian(ext.AsSpan(2, 2), (ushort)sniBody.Length);
        sniBody.CopyTo(ext, 4);

        // ClientHello body: version(2) + random(32) + sidLen(1=0) + csLen(2=2) + cs(2) + compLen(1=1) + comp(1) + extLen(2) + ext
        int bodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + ext.Length;
        var pkt = new byte[5 + 4 + bodyLen];
        pkt[0] = 0x16;
        pkt[1] = 0x03;
        pkt[2] = 0x01;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(3, 2), (ushort)(4 + bodyLen));

        pkt[5] = 0x01; // ClientHello
        pkt[6] = 0x00;
        pkt[7] = (byte)(bodyLen >> 8);
        pkt[8] = (byte)(bodyLen & 0xFF);

        int p = 9;
        pkt[p++] = 0x03;
        pkt[p++] = 0x03;
        p += 32; // random
        pkt[p++] = 0x00; // session id len
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(p, 2), 2);
        p += 2;
        pkt[p++] = 0x13;
        pkt[p++] = 0x01;
        pkt[p++] = 1; // compression len
        pkt[p++] = 0; // null compression
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(p, 2), (ushort)ext.Length);
        p += 2;
        ext.CopyTo(pkt, p);
        return pkt;
    }
}
