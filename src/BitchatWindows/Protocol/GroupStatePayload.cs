using System.Buffers.Binary;
using System.IO;
using System.Text;

namespace BitchatWindows.Protocol;

/// <summary>
/// Creator-signed group state carried inside a Noise group-invite (0x06) or
/// group-key-update (0x07) payload. The byte form deliberately matches the
/// mobile client's GroupStatePayload TLV format.
/// </summary>
public sealed record GroupStatePayload(
    byte[] GroupId,
    string Name,
    byte[] Key,
    uint Epoch,
    IReadOnlyList<GroupMember> Members,
    byte[] CreatorFingerprint,
    byte[] Signature)
{
    private const int MaxNameBytes = 255;

    public static GroupStatePayload? CreateSigned(byte[] groupId, string name, byte[] key, uint epoch,
        IReadOnlyList<GroupMember> members, byte[] creatorFingerprint, Ed25519PacketSigner signer)
    {
        var roster = GroupRoster.Encode(members);
        if (!IsWellFormed(groupId, name, key, members, creatorFingerprint) || roster is null) return null;
        if (!members.Any(member => member.Fingerprint.SequenceEqual(creatorFingerprint) && member.SigningKey.SequenceEqual(signer.PublicKey))) return null;
        var content = GroupStateSigning.Content(groupId, epoch, key, roster, name);
        return new GroupStatePayload(groupId, name, key, epoch, members, creatorFingerprint, signer.SignDetached(content));
    }

    public byte[]? Encode()
    {
        var roster = GroupRoster.Encode(Members);
        if (!IsWellFormed(GroupId, Name, Key, Members, CreatorFingerprint) || roster is null || Signature.Length != 64) return null;
        var name = Encoding.UTF8.GetBytes(Name);
        if (name.Length > MaxNameBytes) return null;
        using var output = new MemoryStream();
        Write(output, 0x01, GroupId);
        Write(output, 0x02, name);
        Write(output, 0x03, Key);
        var epoch = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(epoch, Epoch); Write(output, 0x04, epoch);
        Write(output, 0x05, roster);
        Write(output, 0x06, CreatorFingerprint);
        Write(output, 0x07, Signature);
        return output.ToArray();
    }

    public static bool TryDecode(ReadOnlySpan<byte> data, out GroupStatePayload? state)
    {
        state = null;
        byte[]? groupId = null, key = null, roster = null, creator = null, signature = null;
        string? name = null; uint? epoch = null;
        var offset = 0;
        while (offset < data.Length)
        {
            if (data.Length - offset < 3) return false;
            var type = data[offset++]; var length = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2)); offset += 2;
            if (data.Length - offset < length) return false;
            var value = data.Slice(offset, length); offset += length;
            switch (type)
            {
                case 0x01 when groupId is null && value.Length == 16: groupId = value.ToArray(); break;
                case 0x02 when name is null: name = Encoding.UTF8.GetString(value); if (!Encoding.UTF8.GetBytes(name).SequenceEqual(value)) return false; break;
                case 0x03 when key is null && value.Length == 32: key = value.ToArray(); break;
                case 0x04 when epoch is null && value.Length == 4: epoch = BinaryPrimitives.ReadUInt32BigEndian(value); break;
                case 0x05 when roster is null: roster = value.ToArray(); break;
                case 0x06 when creator is null && value.Length == 32: creator = value.ToArray(); break;
                case 0x07 when signature is null && value.Length == 64: signature = value.ToArray(); break;
            }
        }
        if (groupId is null || name is null || key is null || epoch is null || roster is null || creator is null || signature is null ||
            !GroupRoster.TryDecode(roster, out var members) || members is null || !IsWellFormed(groupId, name, key, members, creator)) return false;
        state = new GroupStatePayload(groupId, name, key, epoch.Value, members, creator, signature);
        return true;
    }

    public bool VerifyCreatorSignature()
    {
        var creator = Members.FirstOrDefault(member => member.Fingerprint.SequenceEqual(CreatorFingerprint));
        var roster = GroupRoster.Encode(Members);
        return creator is not null && roster is not null && GroupStateSigning.Verify(Signature,
            GroupStateSigning.Content(GroupId, Epoch, Key, roster, Name), creator.SigningKey);
    }

    private static bool IsWellFormed(byte[] groupId, string name, byte[] key, IReadOnlyList<GroupMember> members, byte[] creator)
        => groupId.Length == 16 && key.Length == 32 && creator.Length == 32 && !string.IsNullOrWhiteSpace(name) &&
           Encoding.UTF8.GetByteCount(name) <= MaxNameBytes && members.Count is > 0 and <= 16 &&
           members.Any(member => member.Fingerprint.SequenceEqual(creator));

    private static void Write(Stream output, byte type, byte[] value)
    {
        if (value.Length > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(value));
        output.WriteByte(type);
        Span<byte> length = stackalloc byte[2]; BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)value.Length);
        output.Write(length); output.Write(value);
    }
}
