using System.Buffers.Binary;
using System.Numerics;
using CryptographyLab2;
using NUnit.Framework;

namespace CryptographyLab2.Tests;

[TestFixture]
public class RsaCipherServiceTests
{
    [TestCase(RsaCipherService.PrimalityTestKind.Fermat)]
    [TestCase(RsaCipherService.PrimalityTestKind.SolovayStrassen)]
    [TestCase(RsaCipherService.PrimalityTestKind.MillerRabin)]
    public void GeneratedKeyPairsHaveRequiredProperties(
        RsaCipherService.PrimalityTestKind testKind)
    {
        var rsa = new RsaCipherService(testKind, 0.99, 16);
        RsaKeyPair pair = rsa.Keys.GenerateKeyPair();
        BigInteger lower = BigInteger.One << 15;
        BigInteger upper = BigInteger.One << 16;
        BigInteger fourthRootLimit = BigInteger.One << 8;

        Assert.Multiple(() =>
        {
            Assert.That(pair.PrimeP >= lower && pair.PrimeP < upper, Is.True);
            Assert.That(pair.PrimeQ >= lower && pair.PrimeQ < upper, Is.True);
            Assert.That(IsPrimeByTrialDivision((int)pair.PrimeP), Is.True);
            Assert.That(IsPrimeByTrialDivision((int)pair.PrimeQ), Is.True);
            Assert.That(pair.PrimeQ - pair.PrimeP >= (BigInteger.One << 14), Is.True);
            Assert.That(pair.PublicKey.Modulus, Is.EqualTo(pair.PrimeP * pair.PrimeQ));
            Assert.That(pair.PrivateKey.Modulus, Is.EqualTo(pair.PublicKey.Modulus));
            Assert.That(pair.PublicKey.Exponent * pair.PrivateKey.Exponent % pair.EulerTotient,
                Is.EqualTo(BigInteger.One));
            Assert.That(pair.PrivateKey.Exponent > fourthRootLimit, Is.True);
        });
    }

    [Test]
    public void EncryptionRoundTripPreservesZeroBytesAndPartialBlocks()
    {
        var rsa = CreateConfiguredService();
        RsaKeyPair pair = rsa.Keys.GenerateKeyPair();
        int cipherBlockSize = pair.PublicKey.Modulus.ToByteArray(
            isUnsigned: true, isBigEndian: true).Length;
        int plainBlockSize = cipherBlockSize - 1;

        foreach (int length in new[] { 0, 1, 2, 3, 4, 7, 8, 9, 16, 31 })
        {
            byte[] source = Enumerable.Range(0, length)
                .Select(index => (byte)(index * 37)).ToArray();
            if (length > 0)
            {
                source[0] = 0;
                source[^1] = 0;
            }

            byte[] encrypted = rsa.Encrypt(source);
            byte[] decrypted = rsa.Decrypt(encrypted);
            int blockCount = (length + plainBlockSize - 1) / plainBlockSize;

            Assert.Multiple(() =>
            {
                Assert.That(decrypted, Is.EqualTo(source), $"length={length}");
                Assert.That(encrypted.Length,
                    Is.EqualTo(8 + blockCount * cipherBlockSize));
            });
        }
    }

    [Test]
    public void RegenerationChangesCurrentKeyAndSavedKeyStillDecrypts()
    {
        var rsa = CreateConfiguredService();
        RsaKeyPair first = rsa.Keys.GenerateKeyPair();
        byte[] source = [0, 1, 2, 0, 3, 4, 0];
        byte[] firstCiphertext = rsa.Encrypt(source);

        RsaKeyPair second = rsa.Keys.GenerateKeyPair();
        byte[] secondCiphertext = rsa.Encrypt(source);

        Assert.Multiple(() =>
        {
            Assert.That(second.PublicKey.Modulus, Is.Not.EqualTo(first.PublicKey.Modulus));
            Assert.That(rsa.Keys.CurrentKeyPair, Is.EqualTo(second));
            Assert.That(rsa.Decrypt(firstCiphertext, first.PrivateKey), Is.EqualTo(source));
            Assert.That(rsa.Decrypt(secondCiphertext), Is.EqualTo(source));
        });
    }

    [Test]
    public void LargerPrimeCandidatesWorkWithBigIntegerBlocks()
    {
        var rsa = new RsaCipherService(
            RsaCipherService.PrimalityTestKind.MillerRabin, 0.9999, 64);
        RsaKeyPair pair = rsa.Keys.GenerateKeyPair();
        byte[] source = [0, 255, 1, 2, 0, 3, 4, 5, 6, 0];

        Assert.Multiple(() =>
        {
            Assert.That(pair.PrimeP >= (BigInteger.One << 63), Is.True);
            Assert.That(pair.PrimeQ < (BigInteger.One << 64), Is.True);
            Assert.That(rsa.Decrypt(rsa.Encrypt(source)), Is.EqualTo(source));
        });
    }

    [Test]
    public void InvalidConfigurationIsRejected()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new RsaCipherService((RsaCipherService.PrimalityTestKind)99, 0.9, 16));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new RsaCipherService(RsaCipherService.PrimalityTestKind.MillerRabin, 1.0, 16));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new RsaCipherService(RsaCipherService.PrimalityTestKind.MillerRabin, 0.9, 15));
    }

    [Test]
    public void EncryptAndDecryptRequireAKeyPair()
    {
        var rsa = CreateConfiguredService();
        Assert.Throws<InvalidOperationException>(() => rsa.Encrypt([1]));
        Assert.Throws<InvalidOperationException>(() => rsa.Decrypt([1]));
    }

    [Test]
    public void DecryptRejectsDamagedLengthAndOutOfRangeBlock()
    {
        var rsa = CreateConfiguredService();
        RsaKeyPair pair = rsa.Keys.GenerateKeyPair();
        byte[] encrypted = rsa.Encrypt([1, 2, 3]);
        byte[] truncated = encrypted[..^1];
        byte[] wrongLength = encrypted.ToArray();
        BinaryPrimitives.WriteInt64BigEndian(wrongLength.AsSpan(0, 8), 99);
        byte[] invalidBlock = encrypted.ToArray();
        byte[] modulusBytes = pair.PublicKey.Modulus.ToByteArray(
            isUnsigned: true, isBigEndian: true);
        modulusBytes.CopyTo(invalidBlock.AsSpan(8, modulusBytes.Length));

        Assert.Multiple(() =>
        {
            Assert.Throws<InvalidDataException>(() => rsa.Decrypt([]));
            Assert.Throws<InvalidDataException>(() => rsa.Decrypt(truncated));
            Assert.Throws<InvalidDataException>(() => rsa.Decrypt(wrongLength));
            Assert.Throws<InvalidDataException>(() => rsa.Decrypt(invalidBlock));
        });
    }

    private static RsaCipherService CreateConfiguredService() =>
        new(RsaCipherService.PrimalityTestKind.MillerRabin, 0.999, 16);

    private static bool IsPrimeByTrialDivision(int value)
    {
        if (value < 2) return false;
        for (int divisor = 2; divisor <= value / divisor; divisor++)
            if (value % divisor == 0) return false;
        return true;
    }

}
