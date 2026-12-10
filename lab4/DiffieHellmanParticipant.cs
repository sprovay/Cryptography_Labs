using System.Numerics;
using CryptographyLab2;

namespace CryptographyLab4;

public sealed class DiffieHellmanParticipant
{
    internal const int ValueSize = 256;
    private static readonly BigInteger Modulus = new(Convert.FromHexString( // RFC 79719
        "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1" +
        "D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF9" +
        "7D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD6561" +
        "2433F51F5F066ED0856365553DED1AF3B557135E7F57C935" +
        "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE735" +
        "30ACCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FB" +
        "B96ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB19" +
        "0B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61" +
        "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD73" +
        "3BB5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA" +
        "886B423861285C97FFFFFFFFFFFFFFFF"), isUnsigned: true, isBigEndian: true);
    private static readonly BigInteger Order = (Modulus - 1) / 2;
    private static readonly NumberTheoryService NumberTheory = new();

    private readonly BigInteger _exponent;

    public DiffieHellmanParticipant()
    {
        _exponent = GeneratePrivateExponent();
        PublicValue = NumberTheory.ModularPower(2, _exponent, Modulus);
    }

    public BigInteger PublicValue { get; }

    public BigInteger Agree(BigInteger peerPublicValue)
    {
        if (peerPublicValue <= 1 || peerPublicValue >= Modulus - 1 ||
            NumberTheory.ModularPower(peerPublicValue, Order, Modulus) != 1)
        {
            throw new ArgumentException("The peer value must belong to the ffdhe2048 subgroup.",
                nameof(peerPublicValue));
        }

        return NumberTheory.ModularPower(peerPublicValue, _exponent, Modulus);
    }

    internal static byte[] EncodeValue(BigInteger value)
    {
        byte[] significantBytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        var encoded = new byte[ValueSize];
        significantBytes.CopyTo(encoded, encoded.Length - significantBytes.Length);
        return encoded;
    }

    internal static BigInteger DecodeValue(byte[]? bytes)
    {
        if (bytes is null || bytes.Length != ValueSize)
        {
            throw new InvalidDataException($"A public value must contain exactly {ValueSize} bytes.");
        }

        return new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
    }

    internal static void FillRandomBytes(Span<byte> destination)
    {
        using FileStream random = File.OpenRead("/dev/urandom");
        random.ReadExactly(destination);
    }

    private static BigInteger GeneratePrivateExponent()
    {
        Span<byte> bytes = stackalloc byte[ValueSize];
        BigInteger exponent;
        do
        {
            FillRandomBytes(bytes);
            bytes[0] &= 0x7F;
            exponent = new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
        }
        while (exponent < 2 || exponent >= Order);

        bytes.Clear();
        return exponent;
    }
}
