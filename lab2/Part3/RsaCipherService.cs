using System.Buffers.Binary;
using System.Numerics;

namespace CryptographyLab2;

/// <summary>
/// Educational, unpadded RSA over byte arrays. A length header preserves the
/// final partial block and leading/trailing zero bytes.
/// </summary>
public sealed class RsaCipherService
{
    public enum PrimalityTestKind
    {
        Fermat,
        SolovayStrassen,
        MillerRabin
    }

    public sealed class KeyGenerator
    {
        private const int MinimumCandidateBitLength = 16;
        private static readonly BigInteger PublicExponent = 65537;

        private readonly NumberTheoryService _numberTheory = new();
        private readonly IPrimalityTest _primalityTest;
        private readonly MillerRabinPrimalityTest _fermatVerifier;
        private readonly PrimalityTestKind _testKind;
        private readonly double _minimumProbability;
        private readonly int _candidateBitLength;

        public KeyGenerator(
            PrimalityTestKind primalityTest,
            double minimumProbability,
            int candidateBitLength)
        {
            if (!Enum.IsDefined(primalityTest))
                throw new ArgumentOutOfRangeException(nameof(primalityTest));
            if (double.IsNaN(minimumProbability) ||
                minimumProbability < 0.5 || minimumProbability >= 1.0)
            {
                throw new ArgumentOutOfRangeException(nameof(minimumProbability),
                    "The probability must be in [0.5, 1).");
            }
            if (candidateBitLength < MinimumCandidateBitLength)
                throw new ArgumentOutOfRangeException(nameof(candidateBitLength),
                    $"The prime candidate length must be at least {MinimumCandidateBitLength} bits.");

            _testKind = primalityTest;
            _minimumProbability = minimumProbability;
            _candidateBitLength = candidateBitLength;
            _primalityTest = primalityTest switch
            {
                PrimalityTestKind.Fermat => new FermatPrimalityTest(_numberTheory),
                PrimalityTestKind.SolovayStrassen =>
                    new SolovayStrassenPrimalityTest(_numberTheory),
                PrimalityTestKind.MillerRabin =>
                    new MillerRabinPrimalityTest(_numberTheory),
                _ => throw new ArgumentOutOfRangeException(nameof(primalityTest))
            };
            _fermatVerifier = new MillerRabinPrimalityTest(_numberTheory);
        }

        public RsaKeyPair? CurrentKeyPair { get; private set; }

        public RsaKeyPair GenerateKeyPair()
        {
            BigInteger lower = BigInteger.One << (_candidateBitLength - 1);
            BigInteger upper = BigInteger.One << _candidateBitLength;
            BigInteger quarter = BigInteger.One << (_candidateBitLength - 3);

            while (true)
            {
                // Prime ranges are separated by at least 2^(bitLength-2).
                BigInteger p = GeneratePrime(lower, lower + quarter - 1);
                BigInteger q = GeneratePrime(upper - quarter, upper - 1);
                BigInteger modulus = p * q;
                BigInteger phi = (p - 1) * (q - 1);

                if (_numberTheory.GreatestCommonDivisor(PublicExponent, phi) != 1)
                    continue;

                ExtendedGcdResult bezout = _numberTheory.ExtendedGreatestCommonDivisor(
                    PublicExponent, phi);
                BigInteger d = (bezout.X % phi + phi) % phi;

                // A conservative lower limit for d, plus an exact check that d
                // is absent from denominators of the convergents of e/n.
                int fourthRootBits = (GetBitLength(modulus) + 3) / 4;
                if (d <= (BigInteger.One << fourthRootBits) ||
                    IsConvergentDenominator(PublicExponent, modulus, d))
                {
                    continue;
                }

                if (CurrentKeyPair?.PublicKey.Modulus == modulus)
                    continue;

                var pair = new RsaKeyPair(
                    new RsaPublicKey(modulus, PublicExponent),
                    new RsaPrivateKey(modulus, d),
                    p,
                    q);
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
                if (!_primalityTest.IsProbablyPrime(candidate, _minimumProbability))
                    continue;

                // Fermat can accept Carmichael numbers for every coprime base.
                if (_testKind == PrimalityTestKind.Fermat &&
                    !_fermatVerifier.IsProbablyPrime(candidate, 0.9999999999999999))
                    continue;

                // Small demonstration candidates can be checked exactly. This
                // also removes probabilistic false positives from short keys.
                if (_candidateBitLength <= 32 && !IsPrimeByTrialDivision(candidate))
                    continue;

                return candidate;
            }
        }

        private static bool IsPrimeByTrialDivision(BigInteger value)
        {
            if (value < 2) return false;
            if (value == 2) return true;
            if (value.IsEven) return false;

            for (BigInteger divisor = 3; divisor <= value / divisor; divisor += 2)
            {
                if (value % divisor == 0) return false;
            }

            return true;
        }

        private static bool IsConvergentDenominator(
            BigInteger numerator,
            BigInteger denominator,
            BigInteger target)
        {
            BigInteger previousPrevious = 1;
            BigInteger previous = 0;

            while (denominator != 0)
            {
                BigInteger quotient = numerator / denominator;
                BigInteger current = quotient * previous + previousPrevious;
                if (current == target) return true;
                (previousPrevious, previous) = (previous, current);
                (numerator, denominator) = (denominator, numerator % denominator);
            }

            return false;
        }

        private static int GetBitLength(BigInteger value)
        {
            byte[] bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
            int bits = checked((bytes.Length - 1) * 8);
            for (byte top = bytes[0]; top != 0; top >>= 1) bits++;
            return bits;
        }
    }

    private readonly NumberTheoryService _numberTheory = new();

    public RsaCipherService(
        PrimalityTestKind primalityTest,
        double minimumProbability,
        int candidateBitLength)
    {
        Keys = new KeyGenerator(primalityTest, minimumProbability, candidateBitLength);
    }

    public KeyGenerator Keys { get; }

    public byte[] Encrypt(byte[] data) =>
        Encrypt(data, RequireCurrentKeyPair().PublicKey);

    public byte[] Decrypt(byte[] data) =>
        Decrypt(data, RequireCurrentKeyPair().PrivateKey);

    public byte[] Encrypt(byte[] data, RsaPublicKey key)
    {
        ArgumentNullException.ThrowIfNull(data);
        int cipherBlockSize = GetCipherBlockSize(key.Modulus);
        if (key.Exponent <= 0)
            throw new ArgumentOutOfRangeException(nameof(key), "The public exponent must be positive.");

        int plainBlockSize = cipherBlockSize - 1;
        long blockCount = ((long)data.Length + plainBlockSize - 1) / plainBlockSize;
        long outputLength = 8 + blockCount * cipherBlockSize;
        if (outputLength > int.MaxValue)
            throw new ArgumentException("The encrypted data would be too large.", nameof(data));

        byte[] result = new byte[(int)outputLength];
        BinaryPrimitives.WriteInt64BigEndian(result.AsSpan(0, 8), data.Length);

        for (long block = 0; block < blockCount; block++)
        {
            int sourceOffset = checked((int)(block * plainBlockSize));
            int length = Math.Min(plainBlockSize, data.Length - sourceOffset);
            BigInteger message = new BigInteger(
                data.AsSpan(sourceOffset, length),
                isUnsigned: true, isBigEndian: true);
            BigInteger encrypted = _numberTheory.ModularPower(
                message, key.Exponent, key.Modulus);
            WriteFixedWidth(encrypted,
                result.AsSpan(checked((int)(8 + block * cipherBlockSize)), cipherBlockSize));
        }

        return result;
    }

    public byte[] Decrypt(byte[] data, RsaPrivateKey key)
    {
        ArgumentNullException.ThrowIfNull(data);
        int cipherBlockSize = GetCipherBlockSize(key.Modulus);
        if (key.Exponent <= 0)
            throw new ArgumentOutOfRangeException(nameof(key), "The private exponent must be positive.");
        if (data.Length < 8)
            throw new InvalidDataException("The encrypted data has no length header.");

        long originalLength = BinaryPrimitives.ReadInt64BigEndian(data.AsSpan(0, 8));
        if (originalLength < 0 || originalLength > int.MaxValue)
            throw new InvalidDataException("The original length is invalid.");

        int plainBlockSize = cipherBlockSize - 1;
        long blockCount = (originalLength + plainBlockSize - 1) / plainBlockSize;
        if (8 + blockCount * cipherBlockSize != data.Length)
            throw new InvalidDataException("The encrypted block count does not match the length header.");

        byte[] result = new byte[(int)originalLength];
        for (long block = 0; block < blockCount; block++)
        {
            int cipherOffset = checked((int)(8 + block * cipherBlockSize));
            BigInteger encrypted = new BigInteger(
                data.AsSpan(cipherOffset, cipherBlockSize),
                isUnsigned: true, isBigEndian: true);
            if (encrypted >= key.Modulus)
                throw new InvalidDataException("An encrypted block is outside the RSA modulus.");

            BigInteger message = _numberTheory.ModularPower(
                encrypted, key.Exponent, key.Modulus);
            byte[] decoded = message.ToByteArray(isUnsigned: true, isBigEndian: true);
            int resultOffset = checked((int)(block * plainBlockSize));
            int segmentLength = Math.Min(plainBlockSize, result.Length - resultOffset);
            if (decoded.Length > segmentLength)
                throw new InvalidDataException("A decrypted block does not fit its original length.");

            decoded.CopyTo(result.AsSpan(resultOffset + segmentLength - decoded.Length));
        }

        return result;
    }

    private RsaKeyPair RequireCurrentKeyPair() =>
        Keys.CurrentKeyPair ?? throw new InvalidOperationException(
            "Generate an RSA key pair before encrypting or decrypting.");

    private static int GetCipherBlockSize(BigInteger modulus)
    {
        if (modulus <= 255)
            throw new ArgumentOutOfRangeException(nameof(modulus),
                "The RSA modulus must require at least two bytes.");
        return modulus.ToByteArray(isUnsigned: true, isBigEndian: true).Length;
    }

    private static void WriteFixedWidth(BigInteger value, Span<byte> destination)
    {
        byte[] bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (bytes.Length > destination.Length)
            throw new InvalidOperationException("The RSA result does not fit its block.");
        bytes.CopyTo(destination[^bytes.Length..]);
    }
}
