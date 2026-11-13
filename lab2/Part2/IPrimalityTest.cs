using System.Numerics;

namespace CryptographyLab2;

public interface IPrimalityTest
{
    /// <summary>
    /// Returns false for a proven composite and true for a probable prime.
    /// The requested confidence must be in [0.5, 1).
    /// </summary>
    bool IsProbablyPrime(BigInteger value, double minimumProbability);
}
