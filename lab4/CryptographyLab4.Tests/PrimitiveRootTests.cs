using System.Numerics;
using NUnit.Framework;

namespace CryptographyLab4.Tests;

[TestFixture]
public class PrimitiveRootTests
{
    private readonly PrimitiveRootService _roots = new();

    [TestCase(2, new[] { 1 })]
    [TestCase(4, new[] { 3 })]
    [TestCase(9, new[] { 2, 5 })]
    [TestCase(18, new[] { 5, 11 })]
    [TestCase(23, new[] { 5, 7, 10, 11, 14, 15, 17, 19, 20, 21 })]
    public void FindsAllExpectedRoots(int modulus, int[] expected)
    {
        Assert.That(_roots.FindAll(modulus).Select(root => (int)root), Is.EquivalentTo(expected));
        Assert.That(_roots.Count(modulus), Is.EqualTo(new BigInteger(expected.Length)));
    }

    [TestCase(8)]
    [TestCase(12)]
    [TestCase(15)]
    [TestCase(100_000)]
    public void ReturnsNoRootsWhenNoneExist(int modulus)
    {
        Assert.That(_roots.FindAll(modulus), Is.Empty);
        Assert.That(_roots.Count(modulus), Is.EqualTo(BigInteger.Zero));
    }

    [Test]
    public void RejectsModulusBelowTwo()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => _roots.FindAll(1));
        Assert.Throws<ArgumentOutOfRangeException>(() => _roots.Count(1));
    }

    [Test]
    [Explicit("Enumerating every root for all 99,999 moduli takes several minutes.")]
    public void FindsRootsForFullAssignmentRange()
    {
        long totalRoots = 0;
        for (int modulus = 2; modulus <= 100_000; modulus++)
        {
            int count = _roots.FindAll(modulus).Count();
            Assert.That(new BigInteger(count), Is.EqualTo(_roots.Count(modulus)), $"n = {modulus}");
            totalRoots += count;
        }

        Assert.That(totalRoots, Is.EqualTo(216_437_396L));
        TestContext.WriteLine($"Found {totalRoots} primitive roots for 99,999 moduli.");
    }
}
