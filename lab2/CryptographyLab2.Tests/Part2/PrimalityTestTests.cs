using System.Numerics;
using CryptographyLab2;
using NUnit.Framework;

namespace CryptographyLab2.Tests;

[TestFixture]
public class PrimalityTestTests
{
    private readonly NumberTheoryService _numberTheory = new();

    [Test]
    public void AllTestsAcceptSmallAndLargePrimes()
    {
        foreach (IPrimalityTest test in CreateTests())
        {
            foreach (int prime in new[] { 2, 3, 5, 17, 97, 104729 })
            {
                Assert.That(test.IsProbablyPrime(prime, 0.999), Is.True,
                    $"{test.GetType().Name}, n={prime}");
            }
        }
    }

    [Test]
    public void AllTestsAcceptPrimeBeyondMachineIntegerRange()
    {
        BigInteger prime = (BigInteger.One << 127) - 1;
        foreach (IPrimalityTest test in CreateTests())
            Assert.That(test.IsProbablyPrime(prime, 0.999), Is.True,
                test.GetType().Name);
    }

    [Test]
    public void AllTestsRejectTrivialComposites()
    {
        foreach (IPrimalityTest test in CreateTests())
        {
            foreach (int composite in new[] { -7, 0, 1, 4, 10, 100 })
            {
                Assert.That(test.IsProbablyPrime(composite, 0.999), Is.False,
                    $"{test.GetType().Name}, n={composite}");
            }
        }
    }

    [Test]
    public void FixedWitnessTwoRejectsNineForEveryAlgorithm()
    {
        IPrimalityTest[] tests =
        [
            new FixedWitnessFermat(_numberTheory, 2),
            new FixedWitnessSolovayStrassen(_numberTheory, 2),
            new FixedWitnessMillerRabin(_numberTheory, 2)
        ];

        foreach (IPrimalityTest test in tests)
            Assert.That(test.IsProbablyPrime(9, 0.99), Is.False, test.GetType().Name);
    }

    [Test]
    public void SolovayStrassenHandlesNegativeAndZeroJacobiValues()
    {
        var negative = new FixedWitnessSolovayStrassen(_numberTheory, 2);
        var zero = new FixedWitnessSolovayStrassen(_numberTheory, 3);

        Assert.Multiple(() =>
        {
            Assert.That(negative.IsProbablyPrime(11, 0.99), Is.True);
            Assert.That(zero.IsProbablyPrime(9, 0.99), Is.False);
        });
    }

    [Test]
    public void FermatCanAcceptCarmichaelNumberWithCoprimeWitness()
    {
        var fermat = new FixedWitnessFermat(_numberTheory, 2);
        var millerRabin = new FixedWitnessMillerRabin(_numberTheory, 2);

        Assert.Multiple(() =>
        {
            Assert.That(fermat.IsProbablyPrime(561, 0.999), Is.True);
            Assert.That(millerRabin.IsProbablyPrime(561, 0.999), Is.False);
        });
    }

    [Test]
    public void MillerRabinChecksTheEntireSquaringChain()
    {
        // 2047 = 23 * 89 is a strong pseudoprime to base 2, but not base 3.
        var baseTwo = new FixedWitnessMillerRabin(_numberTheory, 2);
        var baseThree = new FixedWitnessMillerRabin(_numberTheory, 3);

        Assert.Multiple(() =>
        {
            Assert.That(baseTwo.IsProbablyPrime(2047, 0.99), Is.True);
            Assert.That(baseThree.IsProbablyPrime(2047, 0.99), Is.False);
        });
    }

    [TestCase(0.5, 1)]
    [TestCase(0.75, 2)]
    [TestCase(0.875, 3)]
    [TestCase(0.9, 4)]
    public void TemplateMethodRunsRequiredNumberOfRounds(
        double minimumProbability, int expectedRounds)
    {
        var test = new CountingPrimalityTest(_numberTheory);

        Assert.That(test.IsProbablyPrime(7, minimumProbability), Is.True);
        Assert.That(test.RoundCount, Is.EqualTo(expectedRounds));
    }

    [Test]
    public void InvalidProbabilitiesAreRejectedEvenForTrivialValues()
    {
        foreach (IPrimalityTest test in CreateTests())
        {
            foreach (double probability in new[]
                { -1.0, 0.49, 1.0, double.NaN, double.PositiveInfinity })
            {
                Assert.Throws<ArgumentOutOfRangeException>(() =>
                    test.IsProbablyPrime(2, probability));
            }
        }
    }

    [Test]
    public void WitnessOutsideAllowedRangeIsRejected()
    {
        var test = new FixedWitnessFermat(_numberTheory, 1);
        Assert.Throws<InvalidOperationException>(() => test.IsProbablyPrime(7, 0.9));
    }

    private IPrimalityTest[] CreateTests() =>
    [
        new FermatPrimalityTest(_numberTheory),
        new SolovayStrassenPrimalityTest(_numberTheory),
        new MillerRabinPrimalityTest(_numberTheory)
    ];

    private sealed class FixedWitnessFermat(NumberTheoryService numberTheory, BigInteger witness)
        : FermatPrimalityTest(numberTheory)
    {
        protected override BigInteger ChooseWitness(BigInteger value) => witness;
    }

    private sealed class FixedWitnessSolovayStrassen(
        NumberTheoryService numberTheory, BigInteger witness)
        : SolovayStrassenPrimalityTest(numberTheory)
    {
        protected override BigInteger ChooseWitness(BigInteger value) => witness;
    }

    private sealed class FixedWitnessMillerRabin(
        NumberTheoryService numberTheory, BigInteger witness)
        : MillerRabinPrimalityTest(numberTheory)
    {
        protected override BigInteger ChooseWitness(BigInteger value) => witness;
    }

    private sealed class CountingPrimalityTest(NumberTheoryService numberTheory)
        : PrimalityTestBase(numberTheory)
    {
        public int RoundCount { get; private set; }

        protected override double SingleRoundPlanningFactor => 0.5;

        protected override BigInteger ChooseWitness(BigInteger value) => 2;

        protected override bool PassesRound(BigInteger value, BigInteger witness)
        {
            RoundCount++;
            return true;
        }
    }
}
