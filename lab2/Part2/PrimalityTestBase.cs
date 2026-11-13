using System.Numerics;

namespace CryptographyLab2;

/// <summary>
/// Template method: validate, handle trivial cases, choose independent witnesses,
/// and let a subclass decide whether each witness passes its test.
/// </summary>
public abstract class PrimalityTestBase : IPrimalityTest
{
    protected PrimalityTestBase(NumberTheoryService numberTheory)
    {
        NumberTheory = numberTheory ?? throw new ArgumentNullException(nameof(numberTheory));
    }

    protected NumberTheoryService NumberTheory { get; }

    /// <summary>
    /// Factor used to choose the number of rounds. It is an error bound for
    /// Solovay-Strassen and Miller-Rabin, but only a heuristic for Fermat.
    /// </summary>
    protected abstract double SingleRoundErrorBound { get; }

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

        double errorBound = SingleRoundErrorBound;
        if (double.IsNaN(errorBound) || errorBound <= 0 || errorBound >= 1)
            throw new InvalidOperationException("The per-round error bound must be in (0, 1).");

        double remainingError = 1.0 - minimumProbability;
        double currentError = 1.0;
        do
        {
            BigInteger witness = ChooseWitness(value);
            if (witness < 2 || witness > value - 2)
                throw new InvalidOperationException("The witness must be in [2, value - 2].");

            if (!PassesRound(value, witness)) return false;
            currentError *= errorBound;
        }
        while (currentError > remainingError);

        return true;
    }

    /// <summary>
    /// Uniformly chooses a witness in [2, value - 2] by rejection sampling.
    /// Can be overridden for repeatable tests.
    /// </summary>
    protected virtual BigInteger ChooseWitness(BigInteger value)
    {
        return UniformBigInteger.Below(value - 3) + 2;
    }
}
