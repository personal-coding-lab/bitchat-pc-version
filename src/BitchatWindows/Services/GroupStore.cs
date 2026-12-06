using System.Security.Cryptography;
using System.Text.Json;
using System.IO;
using BitchatWindows.Protocol;

namespace BitchatWindows.Services;

/// <summary>DPAPI-protected local metadata and symmetric keys for private groups.</summary>
public sealed class GroupStore
{
    private static readonly byte[] Entropy = "bitchat-windows-groups-v1"u8.ToArray();
    private readonly object _gate = new();
    private readonly string _path;
    private readonly List<StoredGroup> _groups;

    public GroupStore(string? path = null)
    {
        _path = path ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "BitchatWindows", "groups.v1");
        _groups = Load();
    }

    public IReadOnlyList<StoredGroup> Snapshot() { lock (_gate) return _groups.ToArray(); }
    public bool TryGet(byte[] groupId, out StoredGroup? group)
    {
        lock (_gate) { group = _groups.FirstOrDefault(item => item.GroupId.SequenceEqual(groupId)); return group is not null; }
    }

    public StoredGroup? Create(string name, GroupMember creator)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 64 || creator.Fingerprint.Length != 32 || creator.SigningKey.Length != 32) return null;
        var group = new StoredGroup(RandomNumberGenerator.GetBytes(16), name, 1, [creator], creator.Fingerprint, RandomNumberGenerator.GetBytes(32));
        return Upsert(group) ? group : null;
    }

    public bool Upsert(StoredGroup group)
    {
        if (!IsValid(group)) return false;
        lock (_gate)
        {
            var index = _groups.FindIndex(item => item.GroupId.SequenceEqual(group.GroupId));
            if (index >= 0 && !SameCreator(_groups[index], group)) return false;
            if (index >= 0) _groups[index] = group; else _groups.Add(group);
            Persist(); return true;
        }
    }

    public bool Remove(byte[] groupId)
    {
        lock (_gate)
        {
            if (_groups.RemoveAll(item => item.GroupId.SequenceEqual(groupId)) == 0) return false;
            Persist(); return true;
        }
    }

    private List<StoredGroup> Load()
    {
        try
        {
            if (!File.Exists(_path)) return [];
            var bytes = ProtectedData.Unprotect(File.ReadAllBytes(_path), Entropy, DataProtectionScope.CurrentUser);
            return JsonSerializer.Deserialize<List<StoredGroup>>(bytes)?.Where(IsValid).DistinctBy(item => Convert.ToHexString(item.GroupId)).ToList() ?? [];
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or JsonException)
        {
            DiagnosticLog.Write($"Could not load protected group state: {ex.Message}");
            return [];
        }
    }

    private void Persist()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(_groups);
        File.WriteAllBytes(_path, ProtectedData.Protect(plaintext, Entropy, DataProtectionScope.CurrentUser));
    }

    private static bool SameCreator(StoredGroup one, StoredGroup other) => one.CreatorFingerprint.SequenceEqual(other.CreatorFingerprint) &&
        one.Members.FirstOrDefault(member => member.Fingerprint.SequenceEqual(one.CreatorFingerprint))?.SigningKey.SequenceEqual(
        other.Members.FirstOrDefault(member => member.Fingerprint.SequenceEqual(other.CreatorFingerprint))?.SigningKey ?? []) == true;
    private static bool IsValid(StoredGroup group) => group.GroupId.Length == 16 && group.Key.Length == 32 && group.CreatorFingerprint.Length == 32 &&
        !string.IsNullOrWhiteSpace(group.Name) && group.Members.Count is > 0 and <= 16 &&
        group.Members.Any(member => member.Fingerprint.SequenceEqual(group.CreatorFingerprint)) &&
        group.Members.All(member => member.Fingerprint.Length == 32 && member.SigningKey.Length == 32);
}

public sealed record StoredGroup(byte[] GroupId, string Name, uint Epoch, IReadOnlyList<GroupMember> Members, byte[] CreatorFingerprint, byte[] Key);
