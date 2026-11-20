using System.Numerics;

namespace CryptographyLab2;

public abstract class PrimalityTestBase : IPrimalityTest
{
    protected PrimalityTestBase(NumberTheoryService numberTheory)
    {
        NumberTheory = numberTheory ?? throw new ArgumentNullException(nameof(numberTheory));
    }

    protected NumberTheoryService NumberTheory { get; }
    protected abstract double SingleRoundPlanningFactor { get; }

    protected abstract bool PassesRound(BigInteger value, BigInteger witness);

    public bool IsProbablyPrime(BigInteger value, double minimumProbability)
    {
        if (double.IsNaN(minimumProbability) ||
            minimumProbability < 0.5 || minimumProbability >= 1.0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(minimumProbability), "The probability must be in [0.5, 1).");
        }

        if (value < 2) return false;
        if (value == 2 || value == 3) return true;
        if (value.IsEven) return false;

        double planningFactor = SingleRoundPlanningFactor;
        if (double.IsNaN(planningFactor) || planningFactor <= 0 || planningFactor >= 1)
            throw new InvalidOperationException("The per-round planning factor must be in (0, 1).");

        double targetFactor = 1.0 - minimumProbability;
        double currentFactor = 1.0;
        do
        {
            BigInteger witness = ChooseWitness(value);
            if (witness < 2 || witness > value - 2)
                throw new InvalidOperationException("The witness must be in [2, value - 2].");

            if (!PassesRound(value, witness)) return false;
            currentFactor *= planningFactor;
        }
        while (currentFactor > targetFactor);

        return true;
    }

    protected virtual BigInteger ChooseWitness(BigInteger value)
    {
        return UniformBigInteger.Below(value - 3) + 2;
    }
}
