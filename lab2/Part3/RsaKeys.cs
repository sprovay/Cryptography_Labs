using System.Numerics;

namespace CryptographyLab2;

public readonly record struct RsaPublicKey(BigInteger Modulus, BigInteger Exponent);

public readonly record struct RsaPrivateKey(BigInteger Modulus, BigInteger Exponent);

public sealed record RsaKeyPair(
    RsaPublicKey PublicKey,
    RsaPrivateKey PrivateKey,
    BigInteger PrimeP,
    BigInteger PrimeQ)
{
    public BigInteger EulerTotient => (PrimeP - 1) * (PrimeQ - 1);

    public BigInteger FermatIterationLowerBound
    {
        get
        {
            BigInteger gap = BigInteger.Abs(PrimeP - PrimeQ);
            BigInteger bound = gap * gap / (8 * BigInteger.Max(PrimeP, PrimeQ)) - 1;
            return BigInteger.Max(BigInteger.Zero, bound);
        }
    }
}
