using NUnit.Framework;

namespace CryptographyLab3.Tests;

[TestFixture]
public class RijndaelTests
{
    private static readonly byte[] ReferencePlaintext =
        Convert.FromHexString("3243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C8");

    private static readonly byte[] ReferenceKey =
        Convert.FromHexString("2B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFE");

    [TestCase(16, 16, 0x1B, "3925841D02DC09FBDC118597196A0B32")]
    [TestCase(16, 24, 0x1B, "F9FB29AEFC384A250340D833B87EBC00")]
    [TestCase(16, 32, 0x1B, "1A6E6C2C662E7DA6501FFB62BC9E93F3")]
    [TestCase(24, 16, 0x1B, "B24D275489E82BB8F7375E0D5FCDB1F481757C538B65148A")]
    [TestCase(24, 24, 0x1B, "725AE43B5F3161DE806A7C93E0BCA93C967EC1AE1B71E1CF")]
    [TestCase(24, 32, 0x1B, "0EBACF199E3315C2E34B24FCC7C46EF4388AA475D66C194C")]
    [TestCase(32, 16, 0x1B, "7D15479076B69A46FFB3B3BEAE97AD8313F622F67FEDB487DE9F06B9ED9C8F19")]
    [TestCase(32, 24, 0x1B, "5D7101727BB25781BF6715B0E6955282B9610E23A43C2EB062699F0EBF5887B2")]
    [TestCase(32, 32, 0x1B, "A49406115DFB30A40418AAFA4869B7C6A886FF31602A7DD19C889DC64F7E4E7A")]
    // Alternate modulus cross-checked against DanielSnadon's Rijndael implementation.
    [TestCase(16, 16, 0x1D, "CB7FA34D0EDE74BC5BDBCC9CBB9BCABB")]
    public void BlockCipher_MatchesReferenceInBothDirections(
        int blockSize, int keySize, byte modulus, string expectedHex)
    {
        var cipher = new RijndaelCipher(blockSize, modulus);
        cipher.SetKey(ReferenceKey[..keySize]);
        byte[] plaintext = ReferencePlaintext[..blockSize];
        byte[] ciphertext = Convert.FromHexString(expectedHex);

        Assert.Multiple(() =>
        {
            Assert.That(cipher.EncryptBlock(plaintext), Is.EqualTo(ciphertext));
            Assert.That(cipher.DecryptBlock(ciphertext), Is.EqualTo(plaintext));
        });
    }

    [Test]
    public void ExpandKey_ProducesKnownAes128RoundKeys()
    {
        byte[][] keys = new RijndaelKeyExpansion(16).ExpandKey(ReferenceKey[..16]);

        Assert.That(keys, Has.Length.EqualTo(11));
        Assert.Multiple(() =>
        {
            Assert.That(keys[0], Is.EqualTo(ReferenceKey[..16]));
            Assert.That(keys[1], Is.EqualTo(Convert.FromHexString("A0FAFE1788542CB123A339392A6C7605")));
            Assert.That(keys[10], Is.EqualTo(Convert.FromHexString("D014F9A8C9EE2589E13F0CC8B6630CA6")));
        });
    }

    [TestCase(16, 24, 13)]
    [TestCase(24, 16, 13)]
    [TestCase(32, 16, 15)]
    public void ExpandKey_SizesRoundKeysByBlockLength(int blockSize, int keySize, int expectedCount)
    {
        byte[][] keys = new RijndaelKeyExpansion(blockSize).ExpandKey(ReferenceKey[..keySize]);

        Assert.That(keys, Has.Length.EqualTo(expectedCount));
        Assert.That(keys.Select(key => key.Length), Is.All.EqualTo(blockSize));
    }

    [TestCase(0)]
    [TestCase(15)]
    [TestCase(33)]
    public void ExpandKey_RejectsIncorrectKeyLength(int keyLength)
    {
        var expansion = new RijndaelKeyExpansion(16);

        Assert.Throws<ArgumentException>(() => expansion.ExpandKey(new byte[keyLength]));
    }

    [Test]
    public void Transform_ProducesKnownFirstRoundAndPreservesInput()
    {
        byte[] initialState = Convert.FromHexString("193DE3BEA0F4E22B9AC68D2AE9F84808");
        byte[] state = initialState.ToArray();
        byte[] key = Convert.FromHexString("A0FAFE1788542CB123A339392A6C7605");

        byte[] result = new RijndaelRoundTransformation(16).Transform(state, key);

        Assert.Multiple(() =>
        {
            Assert.That(result, Is.EqualTo(Convert.FromHexString("A49C7FF2689F352B6B5BEA43026A5049")));
            Assert.That(state, Is.EqualTo(initialState));
        });
    }

    [Test]
    public void BlockCipher_RequiresAKey()
    {
        var cipher = new RijndaelCipher();

        Assert.Throws<InvalidOperationException>(() => cipher.EncryptBlock(new byte[16]));
        Assert.Throws<InvalidOperationException>(() => cipher.DecryptBlock(new byte[16]));
    }

    [Test]
    public void BlockCipher_RejectsBlockSizeMismatch()
    {
        var cipher = new RijndaelCipher();
        cipher.SetKey(ReferenceKey[..16]);

        Assert.Throws<ArgumentException>(() => cipher.EncryptBlock(new byte[15]));
        Assert.Throws<ArgumentException>(() => cipher.DecryptBlock(new byte[17]));
    }
}
