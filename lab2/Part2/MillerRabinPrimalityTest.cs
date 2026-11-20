using System.Numerics;

namespace CryptographyLab2;

public class MillerRabinPrimalityTest(NumberTheoryService numberTheory)
    : PrimalityTestBase(numberTheory)
{
    protected override double SingleRoundPlanningFactor => 0.25;

    protected override bool PassesRound(BigInteger value, BigInteger witness)
    {
        BigInteger oddPart = value - 1;
        int powerOfTwo = 0;
        while (oddPart.IsEven)
        {
            oddPart >>= 1;
            powerOfTwo++;
        }

        BigInteger residue = NumberTheory.ModularPower(witness, oddPart, value);
        if (residue == 1 || residue == value - 1) return true;

        for (int step = 1; step < powerOfTwo; step++)
        {
            residue = residue * residue % value;
            if (residue == value - 1) return true;
            if (residue == 1) return false;
        }

        return false;
    }
}
