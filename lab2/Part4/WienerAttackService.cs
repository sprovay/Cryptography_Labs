using System.Numerics;

namespace CryptographyLab2;

/// <summary>
/// Recovers a vulnerable RSA private exponent from convergents of e/n.
/// </summary>
public sealed class WienerAttackService
{
    public IReadOnlyList<WienerConvergent> ComputeConvergents(RsaPublicKey key)
    {
        ValidateKey(key);
        return EnumerateConvergents(key).ToArray();
    }

    public WienerAttackResult Attack(RsaPublicKey key)
    {
        ValidateKey(key);
        var computed = new List<WienerConvergent>();

        foreach (WienerConvergent convergent in EnumerateConvergents(key))
        {
            computed.Add(convergent);
            if (TryRecoverFromConvergentCore(
                key, convergent, out BigInteger d, out BigInteger phi))
            {
                return new WienerAttackResult(d, phi, computed.AsReadOnly());
            }
        }

        return new WienerAttackResult(null, null, computed.AsReadOnly());
    }

    public bool TryRecoverFromConvergent(
        RsaPublicKey key,
        WienerConvergent convergent,
        out BigInteger privateExponent,
        out BigInteger eulerTotient)
    {
        ValidateKey(key);
        return TryRecoverFromConvergentCore(
            key, convergent, out privateExponent, out eulerTotient);
    }

    internal static BigInteger FloorSquareRoot(BigInteger value)
    {
        if (value < 0)
            throw new ArgumentOutOfRangeException(nameof(value));
        if (value < 2) return value;

        BigInteger estimate = value;
        while (true)
        {
            BigInteger next = (estimate + value / estimate) / 2;
            if (next >= estimate) return estimate;
            estimate = next;
        }
    }

    private static IEnumerable<WienerConvergent> EnumerateConvergents(RsaPublicKey key)
    {
        BigInteger numerator = key.Exponent;
        BigInteger denominator = key.Modulus;
        BigInteger numeratorBeforePrevious = 0;
        BigInteger previousNumerator = 1;
        BigInteger denominatorBeforePrevious = 1;
        BigInteger previousDenominator = 0;

        while (denominator != 0)
        {
            BigInteger quotient = numerator / denominator;
            BigInteger currentNumerator =
                quotient * previousNumerator + numeratorBeforePrevious;
            BigInteger currentDenominator =
                quotient * previousDenominator + denominatorBeforePrevious;

            yield return new WienerConvergent(currentNumerator, currentDenominator);

            (numeratorBeforePrevious, previousNumerator) =
                (previousNumerator, currentNumerator);
            (denominatorBeforePrevious, previousDenominator) =
                (previousDenominator, currentDenominator);
            (numerator, denominator) = (denominator, numerator % denominator);
        }
    }

    private static bool TryRecoverFromConvergentCore(
        RsaPublicKey key,
        WienerConvergent convergent,
        out BigInteger privateExponent,
        out BigInteger eulerTotient)
    {
        privateExponent = 0;
        eulerTotient = 0;

        BigInteger k = convergent.Numerator;
        BigInteger d = convergent.Denominator;
        if (k <= 0 || d <= 0) return false;

        BigInteger productMinusOne = key.Exponent * d - 1;
        if (productMinusOne <= 0 || productMinusOne % k != 0) return false;

        BigInteger phi = productMinusOne / k;
        if (phi <= 0 || phi >= key.Modulus) return false;

        BigInteger sumOfPrimes = key.Modulus - phi + 1;
        BigInteger discriminant =
            sumOfPrimes * sumOfPrimes - 4 * key.Modulus;
        if (discriminant < 0) return false;

        BigInteger root = FloorSquareRoot(discriminant);
        if (root * root != discriminant || !(sumOfPrimes + root).IsEven)
            return false;

        BigInteger p = (sumOfPrimes + root) / 2;
        BigInteger q = (sumOfPrimes - root) / 2;
        if (p <= 1 || q <= 1 || p * q != key.Modulus ||
            (p - 1) * (q - 1) != phi)
            return false;

        privateExponent = d;
        eulerTotient = phi;
        return true;
    }

    private static void ValidateKey(RsaPublicKey key)
    {
        if (key.Modulus <= 3 || key.Exponent <= 1 || key.Exponent >= key.Modulus)
            throw new ArgumentException(
                "The public key must satisfy 1 < exponent < modulus and modulus > 3.",
                nameof(key));
    }
}
