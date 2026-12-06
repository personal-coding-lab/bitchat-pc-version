using BitchatWindows.Protocol;
using BitchatWindows.Services;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

var signer = Ed25519PacketSigner.CreateNew();
var original = new BitchatPacket(BitchatMessageType.Message, [1,2,3,4,5,6,7,8], null, 1_700_000_000_000, System.Text.Encoding.UTF8.GetBytes(new string('x', 1_300)), null, 7);
var signed = signer.Sign(original) ?? throw new Exception("sign failed");
if (!Ed25519PacketSigner.Verify(signed, signer.PublicKey)) throw new Exception("signature rejected");
if (Ed25519PacketSigner.Verify(signed with { Payload = [1] }, signer.PublicKey)) throw new Exception("tampered packet accepted");
var fragments = FragmentAssembler.Fragment(signed, 200);
var assembler = new FragmentAssembler(); byte[]? complete = null;
foreach (var fragment in fragments.OrderByDescending(fragment => fragment.Payload[8])) assembler.TryAppend(fragment, out complete);
if (complete is null || !BinaryProtocol.TryDecode(complete, out var decoded) || decoded?.Payload.SequenceEqual(original.Payload) != true) throw new Exception("fragment round trip failed");
Console.WriteLine("Ed25519 signing and fragment round-trip passed.");

var aliceStatic = new X25519PrivateKeyParameters(new SecureRandom()).GetEncoded();
var bobStatic = new X25519PrivateKeyParameters(new SecureRandom()).GetEncoded();
var alice = new NoiseXXHandshake(NoiseRole.Initiator, aliceStatic);
var bob = new NoiseXXHandshake(NoiseRole.Responder, bobStatic);
var m1 = alice.WriteMessage();
if (bob.ReadMessage(m1).Length != 0) throw new Exception("Noise message 1 payload mismatch");
var m2 = bob.WriteMessage();
if (alice.ReadMessage(m2).Length != 0) throw new Exception("Noise message 2 payload mismatch");
var m3 = alice.WriteMessage();
if (bob.ReadMessage(m3).Length != 0 || !alice.IsComplete || !bob.IsComplete) throw new Exception("Noise XX did not complete");
var (aliceSend, aliceReceive) = alice.Split(); var (bobSend, bobReceive) = bob.Split();
if (!aliceSend.SequenceEqual(bobReceive) || !aliceReceive.SequenceEqual(bobSend)) throw new Exception("Noise split keys disagree");
var sender = new NoiseTransportSession(aliceSend, aliceReceive); var receiver = new NoiseTransportSession(bobSend, bobReceive);
var ciphertext = sender.Encrypt("private message"u8); if (!receiver.Decrypt(ciphertext).SequenceEqual("private message"u8)) throw new Exception("Noise transport decrypt failed");
try { receiver.Decrypt(ciphertext); throw new Exception("Noise replay accepted"); } catch (System.Security.Cryptography.CryptographicException) { }
Console.WriteLine("Noise XX handshake round-trip passed.");

// Canonical Noise_XX_25519_ChaChaPoly_SHA256 vector also exercised by the
// upstream BitChat test suite. This detects protocol-name, prologue, nonce,
// HKDF, and handshake token ordering drift that a self-consistent round trip
// cannot reveal.
static byte[] Hex(string value) => Convert.FromHexString(value);
static void ExpectEqual(byte[] actual, string expected, string name)
{
    if (!actual.SequenceEqual(Hex(expected))) throw new Exception($"Noise vector mismatch: {name}");
}
var vectorPrologue = Hex("4a6f686e2047616c74");
var vectorInitiator = new NoiseXXHandshake(
    NoiseRole.Initiator,
    Hex("e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1"),
    vectorPrologue,
    Hex("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a"));
var vectorResponder = new NoiseXXHandshake(
    NoiseRole.Responder,
    Hex("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893"),
    vectorPrologue,
    Hex("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b"));
var vectorOne = vectorInitiator.WriteMessage(Hex("4c756477696720766f6e204d69736573"));
ExpectEqual(vectorOne, "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79444c756477696720766f6e204d69736573", "message 1");
vectorResponder.ReadMessage(vectorOne);
var vectorTwo = vectorResponder.WriteMessage(Hex("4d757272617920526f746862617264"));
ExpectEqual(vectorTwo, "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f14480884381cbad1f276e038c48378ffce2b65285e08d6b68aaa3629a5a8639392490e5b9bd5269c2f1e4f488ed8831161f19b7815528f8982ffe09be9b5c412f8a0db50f8814c7194e83f23dbd8d162c9326ad", "message 2");
vectorInitiator.ReadMessage(vectorTwo);
var vectorThree = vectorInitiator.WriteMessage(Hex("462e20412e20486179656b"));
ExpectEqual(vectorThree, "c7195ffacac1307ff99046f219750fc47693e23c3cb08b89c2af808b444850a80ae475b9df0f169ae80a89be0865b57f58c9fea0d4ec82a286427402f113e4b6ae769a1d95941d49b25030", "message 3");
vectorResponder.ReadMessage(vectorThree);
ExpectEqual(vectorInitiator.HandshakeHash, "c8e5f64e846193be2a834104c2a009868d6c9f3bd3c186299888b488b2f1f58e", "handshake hash");
if (!vectorInitiator.HandshakeHash.SequenceEqual(vectorResponder.HandshakeHash)) throw new Exception("Noise vector handshake hashes disagree");
Console.WriteLine("Noise XX canonical vector passed.");

var privatePayload = new PrivateMessagePayload("pm-android-compatible-1", "private hello");
var privateWire = privatePayload.Encode() ?? throw new Exception("private message TLV encode failed");
if (!PrivateMessagePayload.TryDecode(privateWire, out var decodedPrivate) || decodedPrivate != privatePayload)
    throw new Exception("private message TLV round trip failed");
if (PrivateMessagePayload.TryDecode([0x00, 0x02, (byte)'x'], out _))
    throw new Exception("truncated private message TLV accepted");
Console.WriteLine("Private-message TLV round-trip passed.");

var privateFile = new PrivateFilePayload("photo.jpg", 4, "image/jpeg", [1, 2, 3, 4]);
var privateFileWire = privateFile.Encode() ?? throw new Exception("private file TLV encode failed");
if (!PrivateFilePayload.TryDecode(privateFileWire, out var decodedFile) || decodedFile is null ||
    decodedFile.FileName != privateFile.FileName || decodedFile.FileSize != privateFile.FileSize ||
    decodedFile.MimeType != privateFile.MimeType || !decodedFile.Content.SequenceEqual(privateFile.Content))
    throw new Exception("private file TLV round trip failed");
if (PrivateFilePayload.TryDecode([0x04, 0, 0, 0, 1, 1], out _))
    throw new Exception("private file without declared size accepted");
Console.WriteLine("Private-file TLV round-trip passed.");

var largeEncrypted = new BitchatPacket(BitchatMessageType.NoiseEncrypted, [1,2,3,4,5,6,7,8], [8,7,6,5,4,3,2,1], 1_700_000_000_000, new byte[70_000], null, 7, 2);
var largeFragments = FragmentAssembler.Fragment(largeEncrypted);
var largeAssembler = new FragmentAssembler(); byte[]? largeComplete = null;
foreach (var fragment in largeFragments) largeAssembler.TryAppend(fragment, out largeComplete);
if (largeComplete is null || !BinaryProtocol.TryDecode(largeComplete, out var largeDecoded) || largeDecoded?.Version != 2 || largeDecoded.Payload.Length != 70_000)
    throw new Exception("v2 encrypted-media fragment round trip failed");
Console.WriteLine("V2 encrypted-media fragment round-trip passed.");

var nostrIdentity = NostrIdentity.FromPrivateKey(Hex("0000000000000000000000000000000000000000000000000000000000000003"));
var nostrEventId = new byte[32];
var nostrSignature = NostrBip340.Sign(nostrEventId, nostrIdentity.PrivateKey, new byte[32]);
ExpectEqual(nostrSignature, "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0", "BIP-340 official vector 0 signature");
if (!NostrBip340.Verify(nostrEventId, Convert.FromHexString(nostrIdentity.PublicKeyHex), nostrSignature))
    throw new Exception("BIP-340 Nostr signature rejected");
nostrSignature[0] ^= 0x01;
if (NostrBip340.Verify(nostrEventId, Convert.FromHexString(nostrIdentity.PublicKeyHex), nostrSignature))
    throw new Exception("tampered BIP-340 Nostr signature accepted");
Console.WriteLine("BIP-340 Nostr signing round-trip passed.");

var groupKey = Enumerable.Range(0, 32).Select(index => (byte)index).ToArray();
var groupEnvelope = GroupMessageCrypto.Seal(Enumerable.Repeat((byte)0x42, 16).ToArray(), 7, groupKey, "group hello"u8.ToArray()) ?? throw new Exception("group seal failed");
var groupWire = groupEnvelope.Encode() ?? throw new Exception("group envelope encode failed");
if (!GroupMessageEnvelope.TryDecode(groupWire, out var decodedGroup) || decodedGroup is null || !GroupMessageCrypto.TryOpen(decodedGroup, groupKey, out var groupPlaintext) || !groupPlaintext!.SequenceEqual("group hello"u8))
    throw new Exception("group envelope round trip failed");
if (GroupMessageCrypto.TryOpen(decodedGroup with { Epoch = 8 }, groupKey, out _)) throw new Exception("group AAD epoch tampering accepted");
Console.WriteLine("Group envelope ChaCha20-Poly1305 round-trip passed.");

var rosterInput = new[] { new GroupMember(Enumerable.Repeat((byte)1, 32).ToArray(), Enumerable.Repeat((byte)2, 32).ToArray(), "Windows") };
var rosterWire = GroupRoster.Encode(rosterInput) ?? throw new Exception("group roster encode failed");
if (!GroupRoster.TryDecode(rosterWire, out var decodedRoster) || decodedRoster is null || decodedRoster.Count != 1 || decodedRoster[0].Nickname != "Windows")
    throw new Exception("group roster round trip failed");
Console.WriteLine("Group roster round-trip passed.");

var groupStateSigner = Ed25519PacketSigner.CreateNew();
var groupStateContent = GroupStateSigning.Content(
    Enumerable.Repeat((byte)0x42, 16).ToArray(),
    7,
    groupKey,
    rosterWire,
    "study-room");
var groupStateSignature = groupStateSigner.SignDetached(groupStateContent);
if (!GroupStateSigning.Verify(groupStateSignature, groupStateContent, groupStateSigner.PublicKey))
    throw new Exception("group state signature rejected");
groupStateContent[0] ^= 0x01;
if (GroupStateSigning.Verify(groupStateSignature, groupStateContent, groupStateSigner.PublicKey))
    throw new Exception("tampered group state accepted");
Console.WriteLine("Group state signing round-trip passed.");

var groupCreator = Ed25519PacketSigner.CreateNew();
var groupCreatorFingerprint = Enumerable.Repeat((byte)0x5A, 32).ToArray();
var signedState = GroupStatePayload.CreateSigned(
    Enumerable.Repeat((byte)0x33, 16).ToArray(), "study-room", groupKey, 1,
    [new GroupMember(groupCreatorFingerprint, groupCreator.PublicKey, "Windows")],
    groupCreatorFingerprint, groupCreator) ?? throw new Exception("group state creation failed");
var stateWire = signedState.Encode() ?? throw new Exception("group state encoding failed");
if (!GroupStatePayload.TryDecode(stateWire, out var decodedState) || decodedState is null || !decodedState.VerifyCreatorSignature())
    throw new Exception("group state payload round trip failed");
stateWire[^1] ^= 0x01;
if (!GroupStatePayload.TryDecode(stateWire, out decodedState) || decodedState is null || decodedState.VerifyCreatorSignature())
    throw new Exception("tampered group state accepted");
Console.WriteLine("Group state payload round-trip passed.");

var signedGroupMessage = GroupMessagePayload.Seal("signed group hello", Guid.NewGuid().ToString(), "Windows", groupCreator,
    1_700_000_000_000, Enumerable.Repeat((byte)0x33, 16).ToArray(), 1, groupKey) ?? throw new Exception("signed group message sealing failed");
if (!GroupMessagePayload.TryOpen(signedGroupMessage, groupKey, out var openedGroupMessage) || openedGroupMessage?.Content != "signed group hello")
    throw new Exception("signed group message round trip failed");
if (GroupMessagePayload.TryOpen(signedGroupMessage, Enumerable.Repeat((byte)0x44, 32).ToArray(), out _))
    throw new Exception("group message opened with wrong key");
Console.WriteLine("Signed group-message round-trip passed.");

var storePath = Path.Combine(Path.GetTempPath(), "bitchat-group-store-" + Guid.NewGuid().ToString("N"));
try
{
    var testGroupStore = new GroupStore(storePath);
    var storedGroup = testGroupStore.Create("persistent-group", new GroupMember(groupCreatorFingerprint, groupCreator.PublicKey, "Windows"))
        ?? throw new Exception("group store creation failed");
    var reloadedGroupStore = new GroupStore(storePath);
    if (!reloadedGroupStore.TryGet(storedGroup.GroupId, out var reloadedGroup) || reloadedGroup is null ||
        !reloadedGroup.Key.SequenceEqual(storedGroup.Key) || reloadedGroup.Name != "persistent-group")
        throw new Exception("DPAPI group store reload failed");
    var takeover = storedGroup with { CreatorFingerprint = Enumerable.Repeat((byte)0xFF, 32).ToArray(), Members = [new GroupMember(Enumerable.Repeat((byte)0xFF, 32).ToArray(), groupCreator.PublicKey, "attacker")] };
    if (reloadedGroupStore.Upsert(takeover)) throw new Exception("group store creator takeover accepted");
    if (!reloadedGroupStore.Remove(storedGroup.GroupId)) throw new Exception("group store removal failed");
}
finally { if (File.Exists(storePath)) File.Delete(storePath); }
Console.WriteLine("DPAPI group-store round-trip passed.");

if (Environment.GetEnvironmentVariable("BITCHAT_NOSTR_CONNECT_TEST") == "1")
{
    using var nostrRelay = new NostrGeoTransport(NostrIdentity.Create());
    await nostrRelay.ConnectAsync();
    if (!nostrRelay.IsConnected) throw new Exception("Nostr relay connection did not reach the open state");
    await nostrRelay.DisconnectAsync();
    Console.WriteLine("Nostr relay connect/disconnect passed.");
}
