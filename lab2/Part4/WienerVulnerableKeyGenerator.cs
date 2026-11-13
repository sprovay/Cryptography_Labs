using System.Numerics;

namespace CryptographyLab2;

/// <summary>
/// Deliberately produces RSA key pairs recoverable by WienerAttackService.
/// </summary>
public sealed class WienerVulnerableKeyGenerator
{
    private readonly NumberTheoryService _numberTheory = new();
    private readonly WienerAttackService _attack = new();
    private readonly MillerRabinPrimalityTest _primalityTest;
    private readonly int _candidateBitLength;
    private readonly double _minimumProbability;

    public WienerVulnerableKeyGenerator(
        int candidateBitLength,
        double minimumProbability = 0.999999)
    {
        if (candidateBitLength < 16)
            throw new ArgumentOutOfRangeException(nameof(candidateBitLength),
                "The prime candidate length must be at least 16 bits.");
        if (double.IsNaN(minimumProbability) ||
            minimumProbability < 0.5 || minimumProbability >= 1)
        {
            throw new ArgumentOutOfRangeException(nameof(minimumProbability),
                "The probability must be in [0.5, 1).");
        }

        _candidateBitLength = candidateBitLength;
        _minimumProbability = minimumProbability;
        _primalityTest = new MillerRabinPrimalityTest(_numberTheory);
    }

    public RsaKeyPair? CurrentKeyPair { get; private set; }

    public RsaKeyPair GenerateKeyPair()
    {
        BigInteger minimum = BigInteger.One << (_candidateBitLength - 1);
        BigInteger maximum = (BigInteger.One << _candidateBitLength) - 1;

        while (true)
        {
            BigInteger p = GeneratePrime(minimum, maximum);
            BigInteger q = GeneratePrime(minimum, maximum);
            if (p == q) continue;

            BigInteger n = p * q;
            BigInteger phi = (p - 1) * (q - 1);
            BigInteger fourthRoot = WienerAttackService.FloorSquareRoot(
                WienerAttackService.FloorSquareRoot(n));
            BigInteger exclusiveLimit = fourthRoot / 3;
            if (exclusiveLimit <= 3) continue;

            BigInteger lastOdd = exclusiveLimit - 1;
            if (lastOdd.IsEven) lastOdd--;
            BigInteger oddCount = (lastOdd - 3) / 2 + 1;
            BigInteger d = 3 + 2 * UniformBigInteger.Below(oddCount);
            if (_numberTheory.GreatestCommonDivisor(d, phi) != 1) continue;

            ExtendedGcdResult bezout = _numberTheory.ExtendedGreatestCommonDivisor(d, phi);
            BigInteger e = (bezout.X % phi + phi) % phi;
            if (e <= 1) continue;

            var pair = new RsaKeyPair(
                new RsaPublicKey(n, e),
                new RsaPrivateKey(n, d),
                p,
                q);
            if (CurrentKeyPair?.PublicKey.Modulus == n) continue;

            WienerAttackResult recovered = _attack.Attack(pair.PublicKey);
            if (recovered.PrivateExponent != d || recovered.EulerTotient != phi)
                continue;

            CurrentKeyPair = pair;
            return pair;
        }
    }

    private BigInteger GeneratePrime(BigInteger minimum, BigInteger maximum)
    {
        BigInteger firstOdd = minimum.IsEven ? minimum + 1 : minimum;
        BigInteger lastOdd = maximum.IsEven ? maximum - 1 : maximum;
        BigInteger oddCount = (lastOdd - firstOdd) / 2 + 1;

        while (true)
        {
            BigInteger candidate = firstOdd + 2 * UniformBigInteger.Below(oddCount);
            double requiredProbability = Math.Max(
                _minimumProbability, 0.9999999999999999);
            if (!_primalityTest.IsProbablyPrime(candidate, requiredProbability))
                continue;
            if (_candidateBitLength <= 32 && !IsPrimeByTrialDivision(candidate))
                continue;
            return candidate;
        }
    }

    private static bool IsPrimeByTrialDivision(BigInteger value)
    {
        for (BigInteger divisor = 3; divisor <= value / divisor; divisor += 2)
        {
            if (value % divisor == 0) return false;
        }

        return true;
    }
}
