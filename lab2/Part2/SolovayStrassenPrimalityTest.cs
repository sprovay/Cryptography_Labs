using System.Numerics;

namespace CryptographyLab2;

public class SolovayStrassenPrimalityTest(NumberTheoryService numberTheory)
    : PrimalityTestBase(numberTheory)
{
    protected override double SingleRoundPlanningFactor => 0.5;

    protected override bool PassesRound(BigInteger value, BigInteger witness)
    {
        int jacobi = NumberTheory.JacobiSymbol(witness, value);
        if (jacobi == 0) return false;

        BigInteger expected = jacobi == -1 ? value - 1 : BigInteger.One;
        return NumberTheory.ModularPower(witness, (value - 1) / 2, value) == expected;
    }
}
