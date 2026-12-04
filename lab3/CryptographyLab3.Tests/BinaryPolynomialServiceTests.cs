using System.Numerics;
using NUnit.Framework;

namespace CryptographyLab3.Tests;

[TestFixture]
public class BinaryPolynomialServiceTests
{
    private readonly BinaryPolynomialService _service = new();

    [TestCase(0x57, 0x83, 0xD4)]
    [TestCase(0x53, 0x53, 0x00)]
    public void Add_SumsCoefficientsModuloTwo(byte left, byte right, byte expected)
    {
        Assert.That(_service.Add(left, right), Is.EqualTo(expected));
    }

    [TestCase(0x57, 0x83, 0x1B, 0xC1)]
    [TestCase(0x80, 0x02, 0x1B, 0x1B)]
    [TestCase(0x80, 0x02, 0x1D, 0x1D)]
    [TestCase(0x00, 0xFF, 0x1B, 0x00)]
    public void Multiply_ReturnsProductReducedBySelectedModulus(
        byte left, byte right, byte modulus, byte expected)
    {
        Assert.That(_service.Multiply(left, right, modulus), Is.EqualTo(expected));
    }

    [Test]
    public void Inverse_ReturnsKnownValueAndRejectsZero()
    {
        Assert.That(_service.Inverse(0x53, 0x1B), Is.EqualTo(0xCA));
        Assert.Throws<DivideByZeroException>(() => _service.Inverse(0, 0x1B));
    }

    [Test]
    public void IrreducibleModuli_AreDistinctAndEachDefinesAField()
    {
        IReadOnlyList<byte> moduli = _service.GetIrreducibleModuli();

        Assert.That(moduli, Has.Count.EqualTo(30));
        Assert.That(moduli, Is.Unique);
        foreach (byte modulus in moduli)
        {
            for (int value = 1; value <= byte.MaxValue; value++)
            {
                byte element = (byte)value;
                byte inverse = _service.Inverse(element, modulus);
                Assert.That(_service.Multiply(element, inverse, modulus), Is.EqualTo(1),
                    $"Element 0x{element:X2}, modulus 0x1{modulus:X2}");
            }
        }
    }

    [TestCase(0x1B, true)]
    [TestCase(0x87, true)]
    [TestCase(0x01, false)]
    [TestCase(0x02, false)]
    public void IsIrreducible_ClassifiesKnownDegreeEightPolynomials(byte modulus, bool expected)
    {
        Assert.That(_service.IsIrreducible(modulus), Is.EqualTo(expected));
    }

    [Test]
    public void FieldOperations_RejectReducibleModulus()
    {
        Assert.That(() => _service.Multiply(0x57, 0x83, 0x01),
            Throws.ArgumentException.With.Property("ParamName").EqualTo("modulus"));
        Assert.That(() => _service.Inverse(0x53, 0x01),
            Throws.ArgumentException.With.Property("ParamName").EqualTo("modulus"));
    }

    [TestCase(0x01, new int[] { })]
    [TestCase(0x07, new[] { 0x07 })]
    [TestCase(0x11B, new[] { 0x11B })]
    [TestCase(0x15, new[] { 0x07, 0x07 })]
    [TestCase(0x36, new[] { 0x02, 0x03, 0x03, 0x07 })]
    public void Factor_ReturnsIrreducibleFactorsWithMultiplicity(int polynomial, int[] expected)
    {
        Assert.That(_service.Factor(polynomial), Is.EqualTo(expected.Select(value => new BigInteger(value))));
    }

    [Test]
    public void Factor_SupportsMasksLargerThanSixtyFourBits()
    {
        IReadOnlyList<BigInteger> factors = _service.Factor(BigInteger.One << 65);

        Assert.That(factors, Is.EqualTo(Enumerable.Repeat(new BigInteger(2), 65)));
    }

    [TestCase(0)]
    [TestCase(-1)]
    public void Factor_RejectsNonPositiveMasks(int polynomial)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => _service.Factor(polynomial));
    }
}
