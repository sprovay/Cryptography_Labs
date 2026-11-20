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
        var rsa = new RsaCipherService(testKind, 0.9999999999999999, 128);
        RsaKeyPair pair = rsa.Keys.GenerateKeyPair();
        BigInteger lower = BigInteger.One << 127;
        BigInteger upper = BigInteger.One << 128;
        BigInteger fourthRootLimit = BigInteger.One << 64;
        var verifier = new MillerRabinPrimalityTest(new NumberTheoryService());

        Assert.Multiple(() =>
        {
            Assert.That(pair.PrimeP >= lower && pair.PrimeP < upper, Is.True);
            Assert.That(pair.PrimeQ >= lower && pair.PrimeQ < upper, Is.True);
            Assert.That(verifier.IsProbablyPrime(pair.PrimeP, 0.9999999999999999), Is.True);
            Assert.That(verifier.IsProbablyPrime(pair.PrimeQ, 0.9999999999999999), Is.True);
            Assert.That(pair.PrimeQ - pair.PrimeP >= (BigInteger.One << 126), Is.True);
            Assert.That(pair.FermatIterationLowerBound,
                Is.GreaterThanOrEqualTo(BigInteger.One << 120));
            Assert.That(pair.PublicKey.Modulus, Is.EqualTo(pair.PrimeP * pair.PrimeQ));
            Assert.That(pair.PrivateKey.Modulus, Is.EqualTo(pair.PublicKey.Modulus));
            Assert.That(pair.PublicKey.Exponent * pair.PrivateKey.Exponent % pair.EulerTotient,
                Is.EqualTo(BigInteger.One));
            Assert.That(pair.PrivateKey.Exponent > fourthRootLimit, Is.True);
        });
    }

    [TestCase(3, 5)]
    [TestCase(11, 47)]
    [TestCase(101, 1009)]
    public void FermatLowerBoundDoesNotExceedActualIterations(int p, int q)
    {
        int modulus = p * q;
        int startingValue = (int)Math.Ceiling(Math.Sqrt(modulus));
        int actualIterations = (p + q) / 2 - startingValue;
        var pair = new RsaKeyPair(
            new RsaPublicKey(modulus, 3), new RsaPrivateKey(modulus, 3), p, q);

        Assert.That(pair.FermatIterationLowerBound,
            Is.LessThanOrEqualTo(new BigInteger(actualIterations)));
    }

    [Test]
    public void EncryptionRoundTripPreservesZeroBytesAndPartialBlocks()
    {
        var rsa = CreateConfiguredService();
        RsaKeyPair pair = rsa.Keys.GenerateKeyPair();
        int cipherBlockSize = pair.PublicKey.Modulus.ToByteArray(
            isUnsigned: true, isBigEndian: true).Length;
        int plainBlockSize = cipherBlockSize - 1;

        foreach (int length in new[] { 0, 1, 2, 3, 4, 7, 8, 9, 16, 31, 32, 33, 65 })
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
            RsaCipherService.PrimalityTestKind.MillerRabin, 0.9999, 160);
        RsaKeyPair pair = rsa.Keys.GenerateKeyPair();
        byte[] source = [0, 255, 1, 2, 0, 3, 4, 5, 6, 0];

        Assert.Multiple(() =>
        {
            Assert.That(pair.PrimeP >= (BigInteger.One << 159), Is.True);
            Assert.That(pair.PrimeQ < (BigInteger.One << 160), Is.True);
            Assert.That(rsa.Decrypt(rsa.Encrypt(source)), Is.EqualTo(source));
        });
    }

    [Test]
    public void InvalidConfigurationIsRejected()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new RsaCipherService((RsaCipherService.PrimalityTestKind)99, 0.9, 128));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new RsaCipherService(RsaCipherService.PrimalityTestKind.MillerRabin, 1.0, 128));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new RsaCipherService(RsaCipherService.PrimalityTestKind.MillerRabin, 0.9, 127));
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
        new(RsaCipherService.PrimalityTestKind.MillerRabin, 0.9999999999999999, 128);

}
