using System.Numerics;

namespace CryptographyLab2;

/// <summary>
/// Fermat's test. The 1/2 per-round value only selects an iteration count:
/// Carmichael numbers have no corresponding universal error guarantee.
/// </summary>
public class FermatPrimalityTest(NumberTheoryService numberTheory)
    : PrimalityTestBase(numberTheory)
{
    protected override double SingleRoundErrorBound => 0.5;

    protected override bool PassesRound(BigInteger value, BigInteger witness) =>
        NumberTheory.GreatestCommonDivisor(witness, value) == 1 &&
        NumberTheory.ModularPower(witness, value - 1, value) == 1;
}
