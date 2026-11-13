using System.Numerics;

namespace CryptographyLab2;

public readonly record struct ExtendedGcdResult(
    BigInteger Gcd,
    BigInteger X,
    BigInteger Y);
