using System.Numerics;

namespace CryptographyLab2;

public interface IPrimalityTest
{
    bool IsProbablyPrime(BigInteger value, double minimumProbability);
}
