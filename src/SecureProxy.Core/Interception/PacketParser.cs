using System.Buffers.Binary;

namespace SecureProxy.Core.Interception;

public readonly struct ParsedPacket
{
    public required bool IsIPv6 { get; init; }
    public required byte Protocol { get; init; }
    public required int IpHeaderLength { get; init; }
    public required int TransportOffset { get; init; }
    public required int PayloadOffset { get; init; }
    public required ushort SrcPort { get; init; }
    public required ushort DstPort { get; init; }
    public required byte TcpFlags { get; init; }
    public bool IsTcpSynOnly => Protocol == 6 && (TcpFlags & 0x12) == 0x02; // SYN set, ACK clear
}

/// <summary>
/// Pure managed, bounds-checked IPv4/IPv6 + TCP/UDP parser and packet rewriter.
/// </summary>
public static class PacketParser
{
    public const byte ProtoTcp = 6;
    public const byte ProtoUdp = 17;

    public static bool TryParse(ReadOnlySpan<byte> packet, out ParsedPacket parsed)
    {
        parsed = default;
        if (packet.Length < 20) return false;

        int version = packet[0] >> 4;
        if (version == 4)
        {
            int ihl = (packet[0] & 0x0F) * 4;
            if (ihl < 20 || packet.Length < ihl) return false;

            byte proto = packet[9];
            return ParseTransport(packet, isIPv6: false, ihl, proto, out parsed);
        }
        if (version == 6)
        {
            if (packet.Length < 40) return false;
            byte nextHeader = packet[6];
            return ParseTransport(packet, isIPv6: true, 40, nextHeader, out parsed);
        }

        return false;
    }

    private static bool ParseTransport(ReadOnlySpan<byte> packet, bool isIPv6, int ipLen, byte proto, out ParsedPacket parsed)
    {
        parsed = default;
        if (proto == ProtoTcp)
        {
            if (packet.Length < ipLen + 20) return false;
            ushort srcPort = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(ipLen, 2));
            ushort dstPort = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(ipLen + 2, 2));
            int tcpHdrLen = ((packet[ipLen + 12] >> 4) & 0x0F) * 4;
            if (tcpHdrLen < 20 || packet.Length < ipLen + tcpHdrLen) return false;
            byte flags = packet[ipLen + 13];

            parsed = new ParsedPacket
            {
                IsIPv6 = isIPv6,
                Protocol = proto,
                IpHeaderLength = ipLen,
                TransportOffset = ipLen,
                PayloadOffset = ipLen + tcpHdrLen,
                SrcPort = srcPort,
                DstPort = dstPort,
                TcpFlags = flags
            };
            return true;
        }

        if (proto == ProtoUdp)
        {
            if (packet.Length < ipLen + 8) return false;
            ushort srcPort = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(ipLen, 2));
            ushort dstPort = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(ipLen + 2, 2));

            parsed = new ParsedPacket
            {
                IsIPv6 = isIPv6,
                Protocol = proto,
                IpHeaderLength = ipLen,
                TransportOffset = ipLen,
                PayloadOffset = ipLen + 8,
                SrcPort = srcPort,
                DstPort = dstPort,
                TcpFlags = 0
            };
            return true;
        }

        return false;
    }

    public static ReadOnlySpan<byte> GetSrcIp(ReadOnlySpan<byte> packet, in ParsedPacket parsed) =>
        parsed.IsIPv6 ? packet.Slice(8, 16) : packet.Slice(12, 4);

    public static ReadOnlySpan<byte> GetDstIp(ReadOnlySpan<byte> packet, in ParsedPacket parsed) =>
        parsed.IsIPv6 ? packet.Slice(24, 16) : packet.Slice(16, 4);

    public static void RewriteEndpoints(
        Span<byte> packet,
        in ParsedPacket parsed,
        ReadOnlySpan<byte> newSrcIp,
        ushort newSrcPort,
        ReadOnlySpan<byte> newDstIp,
        ushort newDstPort)
    {
        if (parsed.IsIPv6)
        {
            newSrcIp.Slice(0, 16).CopyTo(packet.Slice(8, 16));
            newDstIp.Slice(0, 16).CopyTo(packet.Slice(24, 16));
        }
        else
        {
            newSrcIp.Slice(0, 4).CopyTo(packet.Slice(12, 4));
            newDstIp.Slice(0, 4).CopyTo(packet.Slice(16, 4));
        }

        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(parsed.TransportOffset, 2), newSrcPort);
        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(parsed.TransportOffset + 2, 2), newDstPort);
    }

    public static byte[]? BuildTcpRstResponse(ReadOnlySpan<byte> outboundPacket, in ParsedPacket parsed)
    {
        if (parsed.Protocol != ProtoTcp) return null;

        int ipLen = parsed.IsIPv6 ? 40 : 20;
        var rst = new byte[ipLen + 20];

        if (parsed.IsIPv6)
        {
            rst[0] = 0x60;
            BinaryPrimitives.WriteUInt16BigEndian(rst.AsSpan(4, 2), 20);
            rst[6] = ProtoTcp;
            rst[7] = 64;
            GetDstIp(outboundPacket, parsed).CopyTo(rst.AsSpan(8, 16));
            GetSrcIp(outboundPacket, parsed).CopyTo(rst.AsSpan(24, 16));
        }
        else
        {
            rst[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(rst.AsSpan(2, 2), (ushort)(20 + 20));
            rst[8] = 64;
            rst[9] = ProtoTcp;
            GetDstIp(outboundPacket, parsed).CopyTo(rst.AsSpan(12, 4));
            GetSrcIp(outboundPacket, parsed).CopyTo(rst.AsSpan(16, 4));
        }

        BinaryPrimitives.WriteUInt16BigEndian(rst.AsSpan(ipLen, 2), parsed.DstPort);
        BinaryPrimitives.WriteUInt16BigEndian(rst.AsSpan(ipLen + 2, 2), parsed.SrcPort);

        uint inboundSeq = BinaryPrimitives.ReadUInt32BigEndian(outboundPacket.Slice(parsed.TransportOffset + 8, 4));
        uint inboundAck = BinaryPrimitives.ReadUInt32BigEndian(outboundPacket.Slice(parsed.TransportOffset + 4, 4));
        int tcpDataLen = Math.Max(0, outboundPacket.Length - parsed.PayloadOffset);
        uint ackNum = inboundAck + (uint)tcpDataLen + ((parsed.TcpFlags & 0x03) != 0 ? 1u : 0u);

        BinaryPrimitives.WriteUInt32BigEndian(rst.AsSpan(ipLen + 4, 4), inboundSeq);
        BinaryPrimitives.WriteUInt32BigEndian(rst.AsSpan(ipLen + 8, 4), ackNum);
        rst[ipLen + 12] = 0x50; // Data offset 5 (20 bytes)
        rst[ipLen + 13] = 0x14; // RST | ACK
        return rst;
    }

    public static byte[] BuildUdpDnsReplyPacket(
        bool isIPv6,
        ReadOnlySpan<byte> srcIp,
        ushort srcPort,
        ReadOnlySpan<byte> dstIp,
        ushort dstPort,
        ReadOnlySpan<byte> dnsPayload)
    {
        int ipLen = isIPv6 ? 40 : 20;
        int udpLen = 8 + dnsPayload.Length;
        var pkt = new byte[ipLen + udpLen];

        if (isIPv6)
        {
            pkt[0] = 0x60;
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(4, 2), (ushort)udpLen);
            pkt[6] = ProtoUdp;
            pkt[7] = 64;
            srcIp.Slice(0, 16).CopyTo(pkt.AsSpan(8, 16));
            dstIp.Slice(0, 16).CopyTo(pkt.AsSpan(24, 16));
        }
        else
        {
            pkt[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)(ipLen + udpLen));
            pkt[8] = 64;
            pkt[9] = ProtoUdp;
            srcIp.Slice(0, 4).CopyTo(pkt.AsSpan(12, 4));
            dstIp.Slice(0, 4).CopyTo(pkt.AsSpan(16, 4));
        }

        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(ipLen, 2), srcPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(ipLen + 2, 2), dstPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(ipLen + 4, 2), (ushort)udpLen);
        dnsPayload.CopyTo(pkt.AsSpan(ipLen + 8));
        return pkt;
    }
}
