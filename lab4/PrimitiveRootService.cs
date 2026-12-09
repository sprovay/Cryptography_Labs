using System.Numerics;
using CryptographyLab2;

namespace CryptographyLab4;

public sealed class PrimitiveRootService
{
    private readonly NumberTheoryService _numberTheory = new();

    public BigInteger Count(BigInteger modulus)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(modulus, new BigInteger(2));

        return HasPrimitiveRoots(modulus)
            ? _numberTheory.EulerTotientByFactorization(_numberTheory.EulerTotientByFactorization(modulus))
            : BigInteger.Zero;
    }

    public IEnumerable<BigInteger> FindAll(BigInteger modulus)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(modulus, new BigInteger(2));
        if (!HasPrimitiveRoots(modulus))
        {
            return [];
        }

        BigInteger order = _numberTheory.EulerTotientByFactorization(modulus);
        BigInteger[] orderPrimes = DistinctPrimeFactors(order).ToArray();
        BigInteger generator = FindGenerator(modulus, order, orderPrimes);

        return Enumerate(modulus, generator, order);
    }

    private static bool HasPrimitiveRoots(BigInteger modulus)
    {
        if (modulus == 2 || modulus == 4)
        {
            return true;
        }

        BigInteger oddPart = modulus.IsEven ? modulus / 2 : modulus;
        return !oddPart.IsEven && DistinctPrimeFactors(oddPart).Take(2).Count() == 1;
    }

    private BigInteger FindGenerator(BigInteger modulus, BigInteger order, BigInteger[] orderPrimes)
    {
        BigInteger[] testExponents = orderPrimes.Select(prime => order / prime).ToArray();
        for (BigInteger candidate = BigInteger.One; candidate < modulus; candidate++)
        {
            if (_numberTheory.ModularPower(candidate, order, modulus) == 1 &&
                testExponents.All(exponent => _numberTheory.ModularPower(candidate, exponent, modulus) != 1))
            {
                return candidate;
            }
        }

        throw new InvalidOperationException($"No generator found for the cyclic unit group modulo {modulus}.");
    }

    private IEnumerable<BigInteger> Enumerate(BigInteger modulus, BigInteger generator, BigInteger order)
    {
        BigInteger power = BigInteger.One;
        for (BigInteger exponent = BigInteger.Zero; exponent < order; exponent++)
        {
            if (_numberTheory.GreatestCommonDivisor(exponent, order) == 1)
            {
                yield return power;
            }

            power = power * generator % modulus;
        }
    }

    private static IEnumerable<BigInteger> DistinctPrimeFactors(BigInteger value)
    {
        for (BigInteger divisor = 2; divisor <= value / divisor; divisor += divisor == 2 ? 1 : 2)
        {
            if (value % divisor != 0)
            {
                continue;
            }

            yield return divisor;
            do
            {
                value /= divisor;
            }
            while (value % divisor == 0);
        }

        if (value > 1)
        {
            yield return value;
        }
    }
}
