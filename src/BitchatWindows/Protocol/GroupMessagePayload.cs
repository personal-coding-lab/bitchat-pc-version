using System.Buffers.Binary;
using System.IO;
using System.Text;

namespace BitchatWindows.Protocol;

/// <summary>Authenticated plaintext carried inside a <see cref="GroupMessageEnvelope"/>.</summary>
public sealed record GroupMessagePlaintext(string MessageId, byte[] SenderSigningKey, string SenderNickname, ulong TimestampMs, string Content);

/// <summary>Mobile-compatible signed inner group-message codec.</summary>
public static class GroupMessagePayload
{
    private static readonly byte[] Domain = "bitchat-group-msg-v1"u8.ToArray();

    public static GroupMessageEnvelope? Seal(string content, string messageId, string senderNickname,
        Ed25519PacketSigner signer, ulong timestampMs, byte[] groupId, uint epoch, byte[] groupKey)
    {
        if (groupId.Length != 16 || groupKey.Length != 32 || signer.PublicKey.Length != 32 ||
            string.IsNullOrWhiteSpace(content) || !Guid.TryParse(messageId, out _) ||
            Encoding.UTF8.GetByteCount(senderNickname) > 64 || Encoding.UTF8.GetByteCount(content) > 60_000) return null;
        var signature = signer.SignDetached(SigningContent(groupId, epoch, messageId, timestampMs, content));
        using var inner = new MemoryStream();
        Write(inner, 0x01, Encoding.UTF8.GetBytes(messageId));
        Write(inner, 0x02, signer.PublicKey);
        Write(inner, 0x03, Encoding.UTF8.GetBytes(senderNickname));
        var timestamp = new byte[8]; BinaryPrimitives.WriteUInt64BigEndian(timestamp, timestampMs); Write(inner, 0x04, timestamp);
        Write(inner, 0x05, Encoding.UTF8.GetBytes(content));
        Write(inner, 0x06, signature);
        return GroupMessageCrypto.Seal(groupId, epoch, groupKey, inner.ToArray());
    }

    public static bool TryOpen(GroupMessageEnvelope envelope, byte[] groupKey, out GroupMessagePlaintext? message)
    {
        message = null;
        if (!GroupMessageCrypto.TryOpen(envelope, groupKey, out var inner) || inner is null) return false;
        string? messageId = null, nickname = null, content = null;
        byte[]? senderKey = null, signature = null; ulong? timestamp = null; var offset = 0;
        while (offset < inner.Length)
        {
            if (inner.Length - offset < 3) return false;
            var type = inner[offset++]; var length = BinaryPrimitives.ReadUInt16BigEndian(inner.AsSpan(offset, 2)); offset += 2;
            if (inner.Length - offset < length) return false;
            var value = inner.AsSpan(offset, length); offset += length;
            switch (type)
            {
                case 0x01 when messageId is null: messageId = DecodeUtf8(value); break;
                case 0x02 when senderKey is null && value.Length == 32: senderKey = value.ToArray(); break;
                case 0x03 when nickname is null: nickname = DecodeUtf8(value); break;
                case 0x04 when timestamp is null && value.Length == 8: timestamp = BinaryPrimitives.ReadUInt64BigEndian(value); break;
                case 0x05 when content is null: content = DecodeUtf8(value); break;
                case 0x06 when signature is null && value.Length == 64: signature = value.ToArray(); break;
            }
        }
        if (messageId is null || !Guid.TryParse(messageId, out _) || senderKey is null || nickname is null || timestamp is null ||
            content is null || signature is null || string.IsNullOrWhiteSpace(content) ||
            !Ed25519PacketSigner.VerifyDetached(signature, SigningContent(envelope.GroupId, envelope.Epoch, messageId, timestamp.Value, content), senderKey)) return false;
        message = new GroupMessagePlaintext(messageId, senderKey, nickname, timestamp.Value, content);
        return true;
    }

    public static byte[] SigningContent(byte[] groupId, uint epoch, string messageId, ulong timestampMs, string content)
    {
        if (groupId.Length != 16) throw new ArgumentException("A group ID must contain 16 bytes.", nameof(groupId));
        var epochBytes = new byte[4]; var timestampBytes = new byte[8];
        BinaryPrimitives.WriteUInt32BigEndian(epochBytes, epoch); BinaryPrimitives.WriteUInt64BigEndian(timestampBytes, timestampMs);
        return [.. Domain, .. groupId, .. epochBytes, .. Encoding.UTF8.GetBytes(messageId), .. timestampBytes, .. Encoding.UTF8.GetBytes(content)];
    }

    private static string? DecodeUtf8(ReadOnlySpan<byte> bytes)
    {
        var value = Encoding.UTF8.GetString(bytes);
        return Encoding.UTF8.GetBytes(value).SequenceEqual(bytes) ? value : null;
    }

    private static void Write(Stream output, byte type, byte[] value)
    {
        if (value.Length > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(value));
        output.WriteByte(type);
        Span<byte> length = stackalloc byte[2]; BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)value.Length);
        output.Write(length); output.Write(value);
    }
}
