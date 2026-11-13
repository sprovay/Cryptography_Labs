using System.Numerics;

namespace CryptographyLab2;

public class FermatPrimalityTest(NumberTheoryService numberTheory)
    : PrimalityTestBase(numberTheory)
{
    protected override double SingleRoundErrorBound => 0.5;

    protected override bool PassesRound(BigInteger value, BigInteger witness) =>
        NumberTheory.GreatestCommonDivisor(witness, value) == 1 &&
        NumberTheory.ModularPower(witness, value - 1, value) == 1;
}
