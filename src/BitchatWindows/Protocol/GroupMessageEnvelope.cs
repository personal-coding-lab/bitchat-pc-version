using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace BitchatWindows.Protocol;

/// <summary>BitChat 0x25 group-message envelope: group ID, epoch, nonce, ciphertext/tag.</summary>
public sealed record GroupMessageEnvelope(byte[] GroupId, uint Epoch, byte[] Nonce, byte[] Ciphertext)
{
    public byte[]? Encode()
    {
        if (GroupId.Length != 16 || Nonce.Length != 12 || Ciphertext.Length is 0 or > 131_072) return null;
        using var output = new MemoryStream();
        Write(output, 0x01, GroupId);
        Span<byte> epoch = stackalloc byte[4]; BinaryPrimitives.WriteUInt32BigEndian(epoch, Epoch); Write(output, 0x02, epoch);
        Write(output, 0x03, Nonce); Write(output, 0x04, Ciphertext);
        return output.ToArray();
    }

    public static bool TryDecode(ReadOnlySpan<byte> source, out GroupMessageEnvelope? envelope)
    {
        envelope = null; byte[]? group = null, nonce = null, cipher = null; uint? epoch = null; var offset = 0;
        while (offset + 3 <= source.Length)
        {
            var type = source[offset++]; var length = BinaryPrimitives.ReadUInt16BigEndian(source.Slice(offset, 2)); offset += 2;
            if (offset + length > source.Length) return false;
            var value = source.Slice(offset, length); offset += length;
            switch (type)
            {
                case 0x01 when group is null && length == 16: group = value.ToArray(); break;
                case 0x02 when epoch is null && length == 4: epoch = BinaryPrimitives.ReadUInt32BigEndian(value); break;
                case 0x03 when nonce is null && length == 12: nonce = value.ToArray(); break;
                case 0x04 when cipher is null && length is > 16: cipher = value.ToArray(); break;
            }
        }
        if (offset != source.Length || group is null || epoch is null || nonce is null || cipher is null) return false;
        envelope = new GroupMessageEnvelope(group, epoch.Value, nonce, cipher); return true;
    }

    private static void Write(Stream output, byte type, ReadOnlySpan<byte> value)
    {
        output.WriteByte(type); Span<byte> length = stackalloc byte[2]; BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)value.Length)); output.Write(length); output.Write(value);
    }
}

/// <summary>ChaCha20-Poly1305 group envelope crypto with group ID/epoch AAD.</summary>
public static class GroupMessageCrypto
{
    public static GroupMessageEnvelope? Seal(byte[] groupId, uint epoch, byte[] key, byte[] plaintext)
    {
        if (groupId.Length != 16 || key.Length != 32 || plaintext.Length is 0 or > 65_519) return null;
        var nonce = RandomNumberGenerator.GetBytes(12); var ciphertext = new byte[plaintext.Length]; var tag = new byte[16];
        using var cipher = new System.Security.Cryptography.ChaCha20Poly1305(key);
        cipher.Encrypt(nonce, plaintext, ciphertext, tag, Aad(groupId, epoch));
        return new GroupMessageEnvelope(groupId, epoch, nonce, [.. ciphertext, .. tag]);
    }
    public static bool TryOpen(GroupMessageEnvelope envelope, byte[] key, out byte[]? plaintext)
    {
        plaintext = null; if (key.Length != 32) return false;
        try
        {
            if (envelope.Ciphertext.Length <= 16) return false;
            var output = new byte[envelope.Ciphertext.Length - 16];
            using var cipher = new System.Security.Cryptography.ChaCha20Poly1305(key);
            cipher.Decrypt(envelope.Nonce, envelope.Ciphertext[..^16], envelope.Ciphertext[^16..], output, Aad(envelope.GroupId, envelope.Epoch));
            plaintext = output; return true;
        }
        catch { return false; }
    }
    private static byte[] Aad(byte[] groupId, uint epoch) { var aad = new byte[20]; groupId.CopyTo(aad, 0); BinaryPrimitives.WriteUInt32BigEndian(aad.AsSpan(16), epoch); return aad; }
}
