using System.Numerics;
using CryptographyLab2;
using NUnit.Framework;

namespace CryptographyLab2.Tests;

[TestFixture]
public class WienerAttackServiceTests
{
    private readonly WienerAttackService _attack = new();

    [Test]
    public void ContinuedFractionConvergentsMatchKnownFraction()
    {
        IReadOnlyList<WienerConvergent> actual = _attack.ComputeConvergents(
            new RsaPublicKey(7, 3));

        WienerConvergent[] expected =
        [
            new(0, 1),
            new(1, 2),
            new(3, 7)
        ];
        Assert.That(actual, Is.EqualTo(expected));
    }

    [Test]
    public void KnownVulnerableKeyYieldsPrivateExponentTotientAndConvergents()
    {
        // p=101, q=113, phi=11200, d=3, e=7467, n=11413.
        var publicKey = new RsaPublicKey(11413, 7467);
        WienerAttackResult result = _attack.Attack(publicKey);
        IReadOnlyList<WienerConvergent> all = _attack.ComputeConvergents(publicKey);

        Assert.Multiple(() =>
        {
            Assert.That(result.Succeeded, Is.True);
            Assert.That(result.PrivateExponent, Is.EqualTo(new BigInteger(3)));
            Assert.That(result.EulerTotient, Is.EqualTo(new BigInteger(11200)));
            Assert.That(result.Convergents[^1], Is.EqualTo(new WienerConvergent(2, 3)));
            Assert.That(result.Convergents, Is.EqualTo(all.Take(result.Convergents.Count)));
        });
    }

    [Test]
    public void CandidateCanBeCheckedIndependently()
    {
        var publicKey = new RsaPublicKey(11413, 7467);
        bool recovered = _attack.TryRecoverFromConvergent(
            publicKey, new WienerConvergent(2, 3),
            out BigInteger d, out BigInteger phi);
        bool rejected = _attack.TryRecoverFromConvergent(
            publicKey, new WienerConvergent(0, 1),
            out _, out _);

        Assert.Multiple(() =>
        {
            Assert.That(recovered, Is.True);
            Assert.That(d, Is.EqualTo(new BigInteger(3)));
            Assert.That(phi, Is.EqualTo(new BigInteger(11200)));
            Assert.That(rejected, Is.False);
        });
    }

    [Test]
    public void KeyGeneratorProducesRepeatedRecoverablePairs()
    {
        var generator = new WienerVulnerableKeyGenerator(16);
        BigInteger? previousModulus = null;

        for (int iteration = 0; iteration < 3; iteration++)
        {
            RsaKeyPair pair = generator.GenerateKeyPair();
            WienerAttackResult result = _attack.Attack(pair.PublicKey);

            Assert.Multiple(() =>
            {
                Assert.That(IsPrimeByTrialDivision((int)pair.PrimeP), Is.True);
                Assert.That(IsPrimeByTrialDivision((int)pair.PrimeQ), Is.True);
                Assert.That(pair.PublicKey.Modulus, Is.EqualTo(pair.PrimeP * pair.PrimeQ));
                Assert.That(pair.PublicKey.Exponent * pair.PrivateKey.Exponent % pair.EulerTotient,
                    Is.EqualTo(BigInteger.One));
                Assert.That(result.PrivateExponent, Is.EqualTo(pair.PrivateKey.Exponent));
                Assert.That(result.EulerTotient, Is.EqualTo(pair.EulerTotient));
                Assert.That(pair.PublicKey.Modulus, Is.Not.EqualTo(previousModulus));
            });

            previousModulus = pair.PublicKey.Modulus;
        }
    }

    [Test]
    public void RecoveredExponentDecryptsCiphertext()
    {
        var generator = new WienerVulnerableKeyGenerator(16);
        RsaKeyPair pair = generator.GenerateKeyPair();
        WienerAttackResult result = _attack.Attack(pair.PublicKey);
        var rsa = new RsaCipherService(
            RsaCipherService.PrimalityTestKind.MillerRabin, 0.99, 128);
        byte[] source = [0, 1, 2, 3, 0, 255, 0];
        byte[] encrypted = rsa.Encrypt(source, pair.PublicKey);
        byte[] decrypted = rsa.Decrypt(encrypted,
            new RsaPrivateKey(pair.PublicKey.Modulus, result.PrivateExponent!.Value));

        Assert.That(decrypted, Is.EqualTo(source));
    }

    [Test]
    public void KeyFromPartThreeDoesNotYieldPrivateExponent()
    {
        var rsa = new RsaCipherService(
            RsaCipherService.PrimalityTestKind.MillerRabin, 0.9999999999999999, 128);
        RsaKeyPair pair = rsa.Keys.GenerateKeyPair();
        WienerAttackResult result = _attack.Attack(pair.PublicKey);

        Assert.Multiple(() =>
        {
            Assert.That(result.Succeeded, Is.False);
            Assert.That(result.PrivateExponent, Is.Null);
            Assert.That(result.EulerTotient, Is.Null);
            Assert.That(result.Convergents, Is.Not.Empty);
        });
    }

    [Test]
    public void InvalidInputsAreRejected()
    {
        Assert.Throws<ArgumentException>(() =>
            _attack.Attack(new RsaPublicKey(0, 0)));
        Assert.Throws<ArgumentException>(() =>
            _attack.ComputeConvergents(new RsaPublicKey(7, 7)));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new WienerVulnerableKeyGenerator(15));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new WienerVulnerableKeyGenerator(16, double.NaN));
    }

    private static bool IsPrimeByTrialDivision(int value)
    {
        if (value < 2) return false;
        for (int divisor = 2; divisor <= value / divisor; divisor++)
            if (value % divisor == 0) return false;
        return true;
    }
}
