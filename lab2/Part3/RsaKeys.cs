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
}
