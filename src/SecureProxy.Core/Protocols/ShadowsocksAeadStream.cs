using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using SecureProxy.Core.Models;
using BcChaCha20Poly1305 = Org.BouncyCastle.Crypto.Modes.ChaCha20Poly1305;

namespace SecureProxy.Core.Protocols;

/// <summary>
/// Thread-safe bounded replay filter for incoming Shadowsocks AEAD server salts.
/// </summary>
public sealed class SaltReplayFilter
{
    private readonly int _capacity;
    private readonly HashSet<string> _seen = new(StringComparer.Ordinal);
    private readonly Queue<string> _order = new();
    private readonly object _lock = new();

    public SaltReplayFilter(int capacity = 10_000)
    {
        _capacity = Math.Max(64, capacity);
    }

    public bool TryRegister(ReadOnlySpan<byte> salt)
    {
        var key = Convert.ToBase64String(salt);
        lock (_lock)
        {
            if (!_seen.Add(key))
                return false;

            _order.Enqueue(key);
            while (_order.Count > _capacity)
            {
                var oldest = _order.Dequeue();
                _seen.Remove(oldest);
            }
            return true;
        }
    }
}

/// <summary>
/// SIP004 AEAD encrypted stream supporting aes-256-gcm, aes-128-gcm, and chacha20-poly1305.
/// </summary>
public sealed class ShadowsocksAeadStream : Stream
{
    private const int TagSize = 16;
    private const int NonceSize = 12;
    private const int MaxChunkPayload = 0x3FFF;
    private static readonly byte[] InfoBytes = "ss-subkey"u8.ToArray();

    private readonly Stream _inner;
    private readonly ShadowsocksCipher _cipher;
    private readonly int _keySize;
    private readonly byte[] _masterKey;
    private readonly SaltReplayFilter _replayFilter;
    private readonly bool _leaveOpen;

    private byte[]? _initialTargetHeader;
    private byte[]? _writeSubkey;
    private readonly byte[] _writeNonce = new byte[NonceSize];
    private readonly SemaphoreSlim _writeLock = new(1, 1);

    private byte[]? _readSubkey;
    private readonly byte[] _readNonce = new byte[NonceSize];
    private readonly SemaphoreSlim _readLock = new(1, 1);
    private byte[] _readPlainBuffer = Array.Empty<byte>();
    private int _readPlainOffset;
    private int _readPlainCount;
    private bool _disposed;

    public ShadowsocksAeadStream(
        Stream inner,
        ShadowsocksCipher cipher,
        string password,
        byte[]? initialTargetHeader,
        SaltReplayFilter? replayFilter = null,
        bool leaveOpen = false)
    {
        ArgumentNullException.ThrowIfNull(inner);
        _inner = inner;
        _cipher = cipher;
        _keySize = GetKeySize(cipher);
        _masterKey = DeriveMasterKey(password ?? string.Empty, _keySize);
        _initialTargetHeader = initialTargetHeader;
        _replayFilter = replayFilter ?? SharedReplayFilter;
        _leaveOpen = leaveOpen;
    }

    private static readonly SaltReplayFilter SharedReplayFilter = new();

    public static int GetKeySize(ShadowsocksCipher cipher) => cipher switch
    {
        ShadowsocksCipher.Aes256Gcm => 32,
        ShadowsocksCipher.Aes128Gcm => 16,
        ShadowsocksCipher.ChaCha20Poly1305 => 32,
        _ => throw new NotSupportedException($"Unsupported cipher: {cipher}")
    };

    public static byte[] DeriveMasterKey(string password, int keySize)
    {
        byte[]? passBytes = null;
        try
        {
            passBytes = Encoding.UTF8.GetBytes(password);
            var key = new byte[keySize];
            int offset = 0;
            byte[]? prev = null;

            while (offset < keySize)
            {
                var input = prev == null
                    ? passBytes
                    : Combine(prev, passBytes);
                var digest = MD5.HashData(input);
                if (prev != null) CryptographicOperations.ZeroMemory(input);

                int copyLen = Math.Min(digest.Length, keySize - offset);
                Buffer.BlockCopy(digest, 0, key, offset, copyLen);
                offset += copyLen;
                prev = digest;
            }

            if (prev != null) CryptographicOperations.ZeroMemory(prev);
            return key;
        }
        finally
        {
            if (passBytes != null) CryptographicOperations.ZeroMemory(passBytes);
        }
    }

    private static byte[] Combine(byte[] a, byte[] b)
    {
        var res = new byte[a.Length + b.Length];
        Buffer.BlockCopy(a, 0, res, 0, a.Length);
        Buffer.BlockCopy(b, 0, res, a.Length, b.Length);
        return res;
    }

    private static byte[] DeriveSubkey(byte[] masterKey, int keySize, byte[] salt) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA1, masterKey, keySize, salt, InfoBytes);

    public override bool CanRead => _inner.CanRead;
    public override bool CanSeek => false;
    public override bool CanWrite => _inner.CanWrite;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();

    public override async Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        await WriteAsync(buffer.AsMemory(offset, count), cancellationToken).ConfigureAwait(false);

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_writeSubkey == null)
            {
                var salt = RandomNumberGenerator.GetBytes(_keySize);
                _writeSubkey = DeriveSubkey(_masterKey, _keySize, salt);
                await _inner.WriteAsync(salt, cancellationToken).ConfigureAwait(false);
            }

            if (_initialTargetHeader is { Length: > 0 } hdr)
            {
                _initialTargetHeader = null;
                if (buffer.Length > 0 && hdr.Length + buffer.Length <= MaxChunkPayload)
                {
                    var combined = new byte[hdr.Length + buffer.Length];
                    Buffer.BlockCopy(hdr, 0, combined, 0, hdr.Length);
                    buffer.Span.CopyTo(combined.AsSpan(hdr.Length));
                    await WriteEncryptedChunkAsync(combined, cancellationToken).ConfigureAwait(false);
                    return;
                }
                await WriteEncryptedChunkAsync(hdr, cancellationToken).ConfigureAwait(false);
            }

            int pos = 0;
            while (pos < buffer.Length)
            {
                int chunkLen = Math.Min(MaxChunkPayload, buffer.Length - pos);
                await WriteEncryptedChunkCoreAsync(buffer.Slice(pos, chunkLen), cancellationToken).ConfigureAwait(false);
                pos += chunkLen;
            }
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private Task WriteEncryptedChunkAsync(ReadOnlyMemory<byte> payload, CancellationToken ct) =>
        WriteEncryptedChunkCoreAsync(payload, ct);

    private async Task WriteEncryptedChunkCoreAsync(ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        int len = payload.Length;
        // [enc_len(2) + tag(16)] + [enc_payload(len) + tag(16)]
        var packet = new byte[2 + TagSize + len + TagSize];

        Span<byte> lenPlain = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(lenPlain, (ushort)len);

        EncryptAead(_writeSubkey!, _writeNonce, lenPlain, packet.AsSpan(0, 2), packet.AsSpan(2, TagSize));
        IncrementNonce(_writeNonce);

        EncryptAead(_writeSubkey!, _writeNonce, payload.Span, packet.AsSpan(2 + TagSize, len), packet.AsSpan(2 + TagSize + len, TagSize));
        IncrementNonce(_writeNonce);

        await _inner.WriteAsync(packet, ct).ConfigureAwait(false);
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();

    public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        await ReadAsync(buffer.AsMemory(offset, count), cancellationToken).ConfigureAwait(false);

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (buffer.Length == 0) return 0;

        await _readLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_readPlainCount > 0)
            {
                return DrainBufferedPlaintext(buffer.Span);
            }

            if (_readSubkey == null)
            {
                var salt = new byte[_keySize];
                if (!await TryReadExactlyOrEofAsync(salt, cancellationToken).ConfigureAwait(false))
                    return 0;

                if (!_replayFilter.TryRegister(salt))
                    throw new CryptographicException("Shadowsocks AEAD replay detected: duplicate server salt.");

                _readSubkey = DeriveSubkey(_masterKey, _keySize, salt);
            }

            var encLenBlock = new byte[2 + TagSize];
            if (!await TryReadExactlyOrEofAsync(encLenBlock, cancellationToken).ConfigureAwait(false))
                return 0;

            var plainLenBytes = new byte[2];
            DecryptAead(_readSubkey, _readNonce, encLenBlock.AsSpan(0, 2), encLenBlock.AsSpan(2, TagSize), plainLenBytes);
            IncrementNonce(_readNonce);

            int payloadLen = BinaryPrimitives.ReadUInt16BigEndian(plainLenBytes) & MaxChunkPayload;
            if (payloadLen == 0)
                throw new InvalidDataException("Shadowsocks AEAD chunk payload length cannot be zero.");

            var encPayloadBlock = new byte[payloadLen + TagSize];
            await _inner.ReadExactlyAsync(encPayloadBlock, cancellationToken).ConfigureAwait(false);

            var plainPayload = new byte[payloadLen];
            DecryptAead(_readSubkey, _readNonce, encPayloadBlock.AsSpan(0, payloadLen), encPayloadBlock.AsSpan(payloadLen, TagSize), plainPayload);
            IncrementNonce(_readNonce);

            _readPlainBuffer = plainPayload;
            _readPlainOffset = 0;
            _readPlainCount = payloadLen;

            return DrainBufferedPlaintext(buffer.Span);
        }
        finally
        {
            _readLock.Release();
        }
    }

    private int DrainBufferedPlaintext(Span<byte> destination)
    {
        int toCopy = Math.Min(destination.Length, _readPlainCount);
        _readPlainBuffer.AsSpan(_readPlainOffset, toCopy).CopyTo(destination);
        _readPlainOffset += toCopy;
        _readPlainCount -= toCopy;
        if (_readPlainCount == 0)
        {
            CryptographicOperations.ZeroMemory(_readPlainBuffer);
            _readPlainBuffer = Array.Empty<byte>();
            _readPlainOffset = 0;
        }
        return toCopy;
    }

    private async Task<bool> TryReadExactlyOrEofAsync(byte[] buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await _inner.ReadAsync(buffer.AsMemory(offset, buffer.Length - offset), ct).ConfigureAwait(false);
            if (read == 0)
            {
                if (offset == 0) return false;
                throw new EndOfStreamException("Unexpected EOF while reading Shadowsocks AEAD frame.");
            }
            offset += read;
        }
        return true;
    }

    private void EncryptAead(byte[] key, byte[] nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag)
    {
        switch (_cipher)
        {
            case ShadowsocksCipher.Aes256Gcm:
            case ShadowsocksCipher.Aes128Gcm:
                using (var aes = new AesGcm(key, TagSize))
                {
                    aes.Encrypt(nonce, plaintext, ciphertext, tag);
                }
                break;
            case ShadowsocksCipher.ChaCha20Poly1305:
                if (ChaCha20Poly1305.IsSupported)
                {
                    using var chacha = new ChaCha20Poly1305(key);
                    chacha.Encrypt(nonce, plaintext, ciphertext, tag);
                }
                else
                {
                    var engine = new BcChaCha20Poly1305();
                    engine.Init(true, new AeadParameters(new KeyParameter(key), TagSize * 8, nonce));
                    var input = plaintext.ToArray();
                    var output = new byte[engine.GetOutputSize(input.Length)];
                    int len = engine.ProcessBytes(input, 0, input.Length, output, 0);
                    len += engine.DoFinal(output, len);
                    output.AsSpan(0, plaintext.Length).CopyTo(ciphertext);
                    output.AsSpan(plaintext.Length, TagSize).CopyTo(tag);
                    CryptographicOperations.ZeroMemory(input);
                    CryptographicOperations.ZeroMemory(output);
                }
                break;
            default:
                throw new NotSupportedException($"Unsupported cipher: {_cipher}");
        }
    }

    private void DecryptAead(byte[] key, byte[] nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext)
    {
        switch (_cipher)
        {
            case ShadowsocksCipher.Aes256Gcm:
            case ShadowsocksCipher.Aes128Gcm:
                using (var aes = new AesGcm(key, TagSize))
                {
                    aes.Decrypt(nonce, ciphertext, tag, plaintext);
                }
                break;
            case ShadowsocksCipher.ChaCha20Poly1305:
                if (ChaCha20Poly1305.IsSupported)
                {
                    using var chacha = new ChaCha20Poly1305(key);
                    chacha.Decrypt(nonce, ciphertext, tag, plaintext);
                }
                else
                {
                    var engine = new BcChaCha20Poly1305();
                    engine.Init(false, new AeadParameters(new KeyParameter(key), TagSize * 8, nonce));
                    var combined = new byte[ciphertext.Length + tag.Length];
                    ciphertext.CopyTo(combined);
                    tag.CopyTo(combined.AsSpan(ciphertext.Length));
                    var output = new byte[engine.GetOutputSize(combined.Length)];
                    try
                    {
                        int len = engine.ProcessBytes(combined, 0, combined.Length, output, 0);
                        len += engine.DoFinal(output, len);
                        output.AsSpan(0, plaintext.Length).CopyTo(plaintext);
                    }
                    catch (InvalidCipherTextException ex)
                    {
                        throw new CryptographicException("ChaCha20-Poly1305 authentication tag verification failed.", ex);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(combined);
                        CryptographicOperations.ZeroMemory(output);
                    }
                }
                break;
            default:
                throw new NotSupportedException($"Unsupported cipher: {_cipher}");
        }
    }

    private static void IncrementNonce(byte[] nonce)
    {
        for (int i = 0; i < nonce.Length; i++)
        {
            if (++nonce[i] != 0)
                break;
        }
    }

    public override void Flush() => _inner.Flush();
    public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (!_disposed)
        {
            _disposed = true;
            if (disposing)
            {
                CryptographicOperations.ZeroMemory(_masterKey);
                if (_writeSubkey != null) CryptographicOperations.ZeroMemory(_writeSubkey);
                if (_readSubkey != null) CryptographicOperations.ZeroMemory(_readSubkey);
                CryptographicOperations.ZeroMemory(_writeNonce);
                CryptographicOperations.ZeroMemory(_readNonce);
                if (_readPlainBuffer.Length > 0) CryptographicOperations.ZeroMemory(_readPlainBuffer);
                if (!_leaveOpen) _inner.Dispose();
                _writeLock.Dispose();
                _readLock.Dispose();
            }
        }
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        if (!_disposed)
        {
            _disposed = true;
            CryptographicOperations.ZeroMemory(_masterKey);
            if (_writeSubkey != null) CryptographicOperations.ZeroMemory(_writeSubkey);
            if (_readSubkey != null) CryptographicOperations.ZeroMemory(_readSubkey);
            CryptographicOperations.ZeroMemory(_writeNonce);
            CryptographicOperations.ZeroMemory(_readNonce);
            if (_readPlainBuffer.Length > 0) CryptographicOperations.ZeroMemory(_readPlainBuffer);
            if (!_leaveOpen) await _inner.DisposeAsync().ConfigureAwait(false);
            _writeLock.Dispose();
            _readLock.Dispose();
        }
        await base.DisposeAsync().ConfigureAwait(false);
    }
}
