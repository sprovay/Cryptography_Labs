using System.Numerics;

namespace CryptographyLab2;

public readonly record struct WienerConvergent(
    BigInteger Numerator,
    BigInteger Denominator);

public sealed record WienerAttackResult(
    BigInteger? PrivateExponent,
    BigInteger? EulerTotient,
    IReadOnlyList<WienerConvergent> Convergents)
{
    public bool Succeeded => PrivateExponent.HasValue;
}
