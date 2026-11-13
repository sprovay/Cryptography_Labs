using System.Numerics;
using System.Text;
using CryptographyLab2;

var numberTheory = new NumberTheoryService();

Console.WriteLine("Lab 2, part 1: number theory");
Console.WriteLine($"Legendre (5/11) = {numberTheory.LegendreSymbol(5, 11)}");
Console.WriteLine($"Legendre (2/11) = {numberTheory.LegendreSymbol(2, 11)}");
Console.WriteLine($"Jacobi (2/15) = {numberTheory.JacobiSymbol(2, 15)}");
Console.WriteLine($"Jacobi (3/15) = {numberTheory.JacobiSymbol(3, 15)}");

BigInteger a = 240;
BigInteger b = 46;
ExtendedGcdResult bezout = numberTheory.ExtendedGreatestCommonDivisor(a, b);
Console.WriteLine($"Euclidean gcd({a}, {b}) = {numberTheory.GreatestCommonDivisor(a, b)}");
Console.WriteLine($"Extended gcd: {bezout.Gcd} = {a} * {bezout.X} + {b} * {bezout.Y}");
Console.WriteLine($"Binary gcd({a}, {b}) = {numberTheory.BinaryGreatestCommonDivisor(a, b)}");
Console.WriteLine($"4^13 mod 497 = {numberTheory.ModularPower(4, 13, 497)}");

foreach (BigInteger n in new BigInteger[] { 1, 2, 8, 9, 36 })
{
    BigInteger definition = numberTheory.EulerTotientByDefinition(n);
    BigInteger factorization = numberTheory.EulerTotientByFactorization(n);
    BigInteger fourier = numberTheory.EulerTotientByFourier(n);
    BigInteger carmichael = numberTheory.CarmichaelFunction(n);

    if (definition != factorization || definition != fourier)
        throw new InvalidOperationException($"Totient methods disagree for n = {n}.");

    Console.WriteLine($"n={n,2}: phi definition={definition,2}, factorization={factorization,2}, " +
        $"Fourier={fourier,2}; lambda={carmichael}");
}

Console.WriteLine();
Console.WriteLine("Lab 2, part 2: probabilistic primality tests (confidence 0.999)");
IPrimalityTest[] tests =
[
    new FermatPrimalityTest(numberTheory),
    new SolovayStrassenPrimalityTest(numberTheory),
    new MillerRabinPrimalityTest(numberTheory)
];

foreach (IPrimalityTest test in tests)
{
    Console.Write($"{test.GetType().Name,-34}");
    foreach (BigInteger candidate in new BigInteger[] { 97, 221, 561 })
    {
        string verdict = test.IsProbablyPrime(candidate, 0.999)
            ? "probable prime"
            : "composite";
        Console.Write($" {candidate}: {verdict,-14}");
    }
    Console.WriteLine();
}

Console.WriteLine();
Console.WriteLine("Lab 2, part 3: RSA");
var rsa = new RsaCipherService(
    RsaCipherService.PrimalityTestKind.MillerRabin,
    minimumProbability: 0.999,
    candidateBitLength: 32);
RsaKeyPair firstPair = rsa.Keys.GenerateKeyPair();
byte[] source = [0, 0, .. Encoding.UTF8.GetBytes("RSA: данные и нулевые байты"), 0];
byte[] ciphertext = rsa.Encrypt(source);
byte[] restored = rsa.Decrypt(ciphertext);
if (!source.AsSpan().SequenceEqual(restored))
    throw new InvalidOperationException("RSA round-trip failed.");

Console.WriteLine($"Key 1: n={firstPair.PublicKey.Modulus}, e={firstPair.PublicKey.Exponent}, " +
    $"d={firstPair.PrivateKey.Exponent}");
Console.WriteLine($"Encrypted {source.Length} bytes into {ciphertext.Length} bytes; " +
    "decryption restored the original data.");

RsaKeyPair secondPair = rsa.Keys.GenerateKeyPair();
byte[] restoredWithSavedKey = rsa.Decrypt(ciphertext, firstPair.PrivateKey);
if (!source.AsSpan().SequenceEqual(restoredWithSavedKey))
    throw new InvalidOperationException("Decryption with the saved RSA key failed.");

Console.WriteLine($"Key 2: n={secondPair.PublicKey.Modulus}; " +
    "the saved first key still decrypts its ciphertext.");

Console.WriteLine();
Console.WriteLine("Lab 2, part 4: Wiener attack");
var attack = new WienerAttackService();
var vulnerableKeys = new WienerVulnerableKeyGenerator(candidateBitLength: 16);
RsaKeyPair vulnerablePair = vulnerableKeys.GenerateKeyPair();
WienerAttackResult attackResult = attack.Attack(vulnerablePair.PublicKey);
if (attackResult.PrivateExponent != vulnerablePair.PrivateKey.Exponent ||
    attackResult.EulerTotient != vulnerablePair.EulerTotient)
    throw new InvalidOperationException("Wiener attack did not recover the vulnerable key.");

byte[] vulnerableCiphertext = rsa.Encrypt(source, vulnerablePair.PublicKey);
byte[] recoveredPlaintext = rsa.Decrypt(
    vulnerableCiphertext,
    new RsaPrivateKey(vulnerablePair.PublicKey.Modulus, attackResult.PrivateExponent.Value));
if (!source.AsSpan().SequenceEqual(recoveredPlaintext))
    throw new InvalidOperationException("The recovered private exponent did not decrypt the data.");

Console.WriteLine($"Vulnerable public key: n={vulnerablePair.PublicKey.Modulus}, " +
    $"e={vulnerablePair.PublicKey.Exponent}");
Console.WriteLine($"Recovered d={attackResult.PrivateExponent}, " +
    $"phi(n)={attackResult.EulerTotient}");
Console.WriteLine("Convergents of e/n: " + string.Join(", ",
    attackResult.Convergents.Select(value =>
        $"{value.Numerator}/{value.Denominator}")));
Console.WriteLine("The recovered exponent decrypted the data.");

WienerAttackResult safeKeyResult = attack.Attack(secondPair.PublicKey);
Console.WriteLine($"Part 3 key: recovered={safeKeyResult.Succeeded}");
