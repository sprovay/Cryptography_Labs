using System.Numerics;
using CryptographyLab2;
using NUnit.Framework;

namespace CryptographyLab2.Tests;

[TestFixture]
public class NumberTheoryServiceTests
{
    private readonly NumberTheoryService _service = new();

    [TestCase(240, 46, 2)]
    [TestCase(-240, 46, 2)]
    [TestCase(0, -46, 46)]
    [TestCase(0, 0, 0)]
    public void GcdAlgorithmsAgreeAndBezoutIdentityHolds(long a, long b, long expected)
    {
        BigInteger gcd = _service.GreatestCommonDivisor(a, b);
        BigInteger binary = _service.BinaryGreatestCommonDivisor(a, b);
        ExtendedGcdResult extended = _service.ExtendedGreatestCommonDivisor(a, b);
        BigInteger expectedGcd = expected;

        Assert.Multiple(() =>
        {
            Assert.That(gcd, Is.EqualTo(expectedGcd));
            Assert.That(binary, Is.EqualTo(expectedGcd));
            Assert.That(extended.Gcd, Is.EqualTo(expectedGcd));
            Assert.That(a * extended.X + b * extended.Y, Is.EqualTo(expectedGcd));
        });
    }

    [Test]
    public void LargeValuesWorkWithoutMachineIntegerOverflow()
    {
        BigInteger common = BigInteger.Parse("123456789012345678901234567890");
        BigInteger a = common * 17;
        BigInteger b = common * 29;

        Assert.That(_service.BinaryGreatestCommonDivisor(a, b), Is.EqualTo(common));
        Assert.That(_service.GreatestCommonDivisor(a, b), Is.EqualTo(common));
    }

    [TestCase(4, 13, 497, 445)]
    [TestCase(-2, 3, 5, 2)]
    [TestCase(0, 0, 7, 1)]
    [TestCase(10, 0, 1, 0)]
    public void ModularPowerProducesExpectedResidue(
        long value, long exponent, long modulus, long expected)
    {
        Assert.That(_service.ModularPower(value, exponent, modulus), Is.EqualTo(new BigInteger(expected)));
    }

    [Test]
    public void ModularPowerRejectsInvalidDomain()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => _service.ModularPower(2, -1, 5));
        Assert.Throws<ArgumentOutOfRangeException>(() => _service.ModularPower(2, 3, 0));
    }

    [TestCase(5, 11, 1)]
    [TestCase(2, 11, -1)]
    [TestCase(11, 11, 0)]
    [TestCase(-1, 7, -1)]
    public void LegendreSymbolMatchesKnownValues(long a, long p, int expected)
    {
        Assert.That(_service.LegendreSymbol(a, p), Is.EqualTo(expected));
    }

    [TestCase(2, 15, 1)]
    [TestCase(3, 15, 0)]
    [TestCase(-1, 7, -1)]
    [TestCase(5, 11, 1)]
    [TestCase(2, 1, 1)]
    public void JacobiSymbolMatchesKnownValues(long a, long n, int expected)
    {
        Assert.That(_service.JacobiSymbol(a, n), Is.EqualTo(expected));
    }

    [Test]
    public void SymbolsRejectInvalidDenominators()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => _service.LegendreSymbol(1, 2));
        Assert.Throws<ArgumentOutOfRangeException>(() => _service.JacobiSymbol(1, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => _service.JacobiSymbol(1, 10));
    }

    [Test]
    public void ThreeTotientMethodsAgreeForFirstHundredPositiveIntegers()
    {
        for (int n = 1; n <= 100; n++)
        {
            BigInteger expected = _service.EulerTotientByDefinition(n);
            Assert.Multiple(() =>
            {
                Assert.That(_service.EulerTotientByFactorization(n), Is.EqualTo(expected), $"n={n}");
                Assert.That(_service.EulerTotientByFourier(n), Is.EqualTo(expected), $"n={n}");
            });
        }
    }

    [TestCase(1, 1)]
    [TestCase(2, 1)]
    [TestCase(4, 2)]
    [TestCase(8, 2)]
    [TestCase(16, 4)]
    [TestCase(9, 6)]
    [TestCase(36, 6)]
    [TestCase(45, 12)]
    public void CarmichaelFunctionMatchesKnownValues(long n, long expected)
    {
        Assert.That(_service.CarmichaelFunction(n), Is.EqualTo(new BigInteger(expected)));
    }

    [Test]
    public void TotientAndCarmichaelRejectNonpositiveInput()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => _service.EulerTotientByDefinition(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => _service.EulerTotientByFactorization(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => _service.EulerTotientByFourier(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => _service.CarmichaelFunction(0));
    }
}
