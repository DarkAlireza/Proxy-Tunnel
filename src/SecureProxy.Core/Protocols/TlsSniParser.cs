using System.Buffers.Binary;
using System.Text;
using SecureProxy.Core.Security;

namespace SecureProxy.Core.Protocols;

/// <summary>
/// Pure, bounds-checked TLS ClientHello SNI hostname parser.
/// Never throws on truncated or malformed inputs.
/// </summary>
public static class TlsSniParser
{
    public static bool TryExtractSni(ReadOnlySpan<byte> data, out string? hostname)
    {
        hostname = null;

        // TLS record header (5 bytes) + Handshake header (4 bytes) + ClientHello fixed body (34 bytes)
        if (data.Length < 5 + 4 + 34)
            return false;

        // Record type 0x16 = Handshake
        if (data[0] != 0x16)
            return false;

        // Legacy TLS record version 0x03 0x00..0x04
        if (data[1] != 0x03 || data[2] > 0x04)
            return false;

        int recordLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(3, 2));
        if (recordLen <= 0)
            return false;

        int recordEnd = Math.Min(data.Length, 5 + recordLen);
        int pos = 5;

        // Handshake type 0x01 = ClientHello
        if (pos + 4 > recordEnd || data[pos] != 0x01)
            return false;

        int handshakeLen = (data[pos + 1] << 16) | (data[pos + 2] << 8) | data[pos + 3];
        pos += 4;
        int helloEnd = Math.Min(recordEnd, pos + handshakeLen);

        // ClientVersion (2) + Random (32)
        if (pos + 34 > helloEnd)
            return false;
        pos += 34;

        // Session ID length (1 byte)
        if (pos + 1 > helloEnd)
            return false;
        int sessionIdLen = data[pos++];
        if (pos + sessionIdLen > helloEnd)
            return false;
        pos += sessionIdLen;

        // Cipher suites length (2 bytes)
        if (pos + 2 > helloEnd)
            return false;
        int cipherSuitesLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos, 2));
        pos += 2;
        if (pos + cipherSuitesLen > helloEnd)
            return false;
        pos += cipherSuitesLen;

        // Compression methods length (1 byte)
        if (pos + 1 > helloEnd)
            return false;
        int compressionLen = data[pos++];
        if (pos + compressionLen > helloEnd)
            return false;
        pos += compressionLen;

        // Extensions total length (2 bytes)
        if (pos + 2 > helloEnd)
            return false;
        int extensionsLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos, 2));
        pos += 2;
        int extensionsEnd = Math.Min(helloEnd, pos + extensionsLen);

        while (pos + 4 <= extensionsEnd)
        {
            ushort extType = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos, 2));
            ushort extLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos + 2, 2));
            pos += 4;

            if (pos + extLen > extensionsEnd)
                return false;

            if (extType == 0x0000) // server_name extension
            {
                if (extLen < 2)
                    return false;

                int listLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos, 2));
                int listPos = pos + 2;
                int listEnd = Math.Min(pos + extLen, listPos + listLen);

                while (listPos + 3 <= listEnd)
                {
                    byte nameType = data[listPos++];
                    int nameLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(listPos, 2));
                    listPos += 2;

                    if (listPos + nameLen > listEnd)
                        return false;

                    if (nameType == 0x00 && nameLen > 0 && nameLen <= 255)
                    {
                        var candidate = Encoding.ASCII.GetString(data.Slice(listPos, nameLen));
                        if (InputValidator.IsValidHost(candidate))
                        {
                            hostname = candidate;
                            return true;
                        }
                        return false;
                    }

                    listPos += nameLen;
                }
                return false;
            }

            pos += extLen;
        }

        return false;
    }
}
