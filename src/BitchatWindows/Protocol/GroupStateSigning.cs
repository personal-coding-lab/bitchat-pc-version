using System.Buffers.Binary;
using System.Security.Cryptography;

namespace BitchatWindows.Protocol;

/// <summary>Canonical bytes signed by a group creator for invite/key-update state.</summary>
public static class GroupStateSigning
{
    public static byte[] Content(byte[] groupId, uint epoch, byte[] key, byte[] roster, string name)
    {
        if (groupId.Length != 16 || key.Length != 32) throw new ArgumentException("Invalid group state dimensions.");
        Span<byte> epochBytes = stackalloc byte[4]; BinaryPrimitives.WriteUInt32BigEndian(epochBytes, epoch);
        return [.. "bitchat-group-v1"u8, .. groupId, .. epochBytes.ToArray(), .. SHA256.HashData(key), .. SHA256.HashData(roster), .. SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(name))];
    }

    public static bool Verify(byte[] signature, byte[] signingContent, byte[] creatorSigningKey) =>
        signature.Length == 64 && creatorSigningKey.Length == 32 && Ed25519PacketSigner.VerifyDetached(signature, signingContent, creatorSigningKey);
}
