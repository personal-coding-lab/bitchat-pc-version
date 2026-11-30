using System.IO;

namespace BitchatWindows.Protocol;

/// <summary>Deterministic BitChat group roster codec shared by signed invite/key-update payloads.</summary>
public sealed record GroupMember(byte[] Fingerprint, byte[] SigningKey, string Nickname);

public static class GroupRoster
{
    public static byte[]? Encode(IReadOnlyList<GroupMember> members)
    {
        if (members.Count is 0 or > 16) return null;
        using var output = new MemoryStream(); output.WriteByte((byte)members.Count);
        foreach (var member in members)
        {
            var name = System.Text.Encoding.UTF8.GetBytes(member.Nickname);
            if (member.Fingerprint.Length != 32 || member.SigningKey.Length != 32 || name.Length > 64) return null;
            output.Write(member.Fingerprint); output.Write(member.SigningKey); output.WriteByte((byte)name.Length); output.Write(name);
        }
        return output.ToArray();
    }

    public static bool TryDecode(ReadOnlySpan<byte> data, out IReadOnlyList<GroupMember>? members)
    {
        members = null; if (data.Length < 1 || data[0] is 0 or > 16) return false;
        var offset = 1; var result = new List<GroupMember>(data[0]);
        for (var i = 0; i < data[0]; i++)
        {
            if (offset + 65 > data.Length) return false;
            var fingerprint = data.Slice(offset, 32).ToArray(); var key = data.Slice(offset + 32, 32).ToArray(); var nameLength = data[offset + 64]; offset += 65;
            if (offset + nameLength > data.Length) return false;
            var name = System.Text.Encoding.UTF8.GetString(data.Slice(offset, nameLength)); offset += nameLength;
            result.Add(new GroupMember(fingerprint, key, name));
        }
        if (offset != data.Length) return false; members = result; return true;
    }
}
