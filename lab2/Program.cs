using System.Numerics;
using System.Text;
using CryptographyLab2;

var numberTheory = new NumberTheoryService();

Console.WriteLine("1. Теория чисел");
Console.WriteLine($"Символ Лежандра (5/11) = {numberTheory.LegendreSymbol(5, 11)}");
Console.WriteLine($"Символ Якоби (2/15) = {numberTheory.JacobiSymbol(2, 15)}");

BigInteger a = 240;
BigInteger b = 46;
ExtendedGcdResult bezout = numberTheory.ExtendedGreatestCommonDivisor(a, b);
Console.WriteLine($"НОД({a}, {b}) по Евклиду = {numberTheory.GreatestCommonDivisor(a, b)}");
Console.WriteLine($"Расширенный алгоритм Евклида: {bezout.Gcd} = {a}·({bezout.X}) + {b}·({bezout.Y})");
Console.WriteLine($"НОД({a}, {b}) по бинарному алгоритму = {numberTheory.BinaryGreatestCommonDivisor(a, b)}");
Console.WriteLine($"4^13 mod 497 = {numberTheory.ModularPower(4, 13, 497)}");

foreach (BigInteger n in new BigInteger[] { 1, 8, 9, 36 })
{
    BigInteger byDefinition = numberTheory.EulerTotientByDefinition(n);
    BigInteger byFactorization = numberTheory.EulerTotientByFactorization(n);
    BigInteger byFourier = numberTheory.EulerTotientByFourier(n);
    if (byDefinition != byFactorization || byDefinition != byFourier)
        throw new InvalidOperationException($"Разные значения функции Эйлера для n={n}.");

    Console.WriteLine($"n={n}: φ(n) по определению={byDefinition}, по разложению={byFactorization}, " +
        $"по ДПФ={byFourier}; λ(n)={numberTheory.CarmichaelFunction(n)}");
}

Console.WriteLine("\n2. Вероятностные тесты простоты (параметр 0,999)");
var primalityTests = new (string Name, IPrimalityTest Test)[]
{
    ("Ферма", new FermatPrimalityTest(numberTheory)),
    ("Соловея–Штрассена", new SolovayStrassenPrimalityTest(numberTheory)),
    ("Миллера–Рабина", new MillerRabinPrimalityTest(numberTheory))
};

foreach (var (name, test) in primalityTests)
{
    Console.WriteLine($"{name}: 97 — {Verdict(test, 97)}, 9 — {Verdict(test, 9)}, " +
        $"561 — {Verdict(test, 561)}");
}

Console.WriteLine("\n3. RSA: генерация ключей, шифрование и дешифрование");
var rsa = new RsaCipherService(
    RsaCipherService.PrimalityTestKind.MillerRabin, 0.9999999999999999, 128);
RsaKeyPair firstPair = rsa.Keys.GenerateKeyPair();
byte[] source = [0, .. Encoding.UTF8.GetBytes("Демонстрация RSA"), 0];
byte[] ciphertext = rsa.Encrypt(source);
byte[] decrypted = rsa.Decrypt(ciphertext);
if (!decrypted.AsSpan().SequenceEqual(source))
    throw new InvalidOperationException("RSA не восстановил исходные данные.");

Console.WriteLine($"Первая пара: p={firstPair.PrimeP}, q={firstPair.PrimeQ}, " +
    $"n={firstPair.PublicKey.Modulus}, e={firstPair.PublicKey.Exponent}, d={firstPair.PrivateKey.Exponent}");
Console.WriteLine($"Нижняя оценка числа итераций атаки Ферма: " +
    $"{firstPair.FermatIterationLowerBound}");
Console.WriteLine($"Исходные байты: {Convert.ToHexString(source)}");
Console.WriteLine($"Шифртекст:      {Convert.ToHexString(ciphertext)}");
Console.WriteLine($"После расшифрования: {Convert.ToHexString(decrypted)}");

RsaKeyPair secondPair = rsa.Keys.GenerateKeyPair();
if (secondPair.PublicKey.Modulus == firstPair.PublicKey.Modulus ||
    !rsa.Decrypt(ciphertext, firstPair.PrivateKey).AsSpan().SequenceEqual(source))
{
    throw new InvalidOperationException("Повторная генерация ключей нарушила работу RSA.");
}
Console.WriteLine($"Повторная генерация: новый модуль n={secondPair.PublicKey.Modulus}; " +
    "сохранённый старый ключ расшифровывает прежний шифртекст.");

Console.WriteLine("\n4. Атака Винера");
var attack = new WienerAttackService();
WienerAttackResult ordinaryResult = attack.Attack(firstPair.PublicKey);
if (ordinaryResult.Succeeded)
    throw new InvalidOperationException("Атака Винера восстановила обычный ключ RSA.");
Console.WriteLine("Для ключа из части 3 экспонента не восстановлена.");

var vulnerableGenerator = new WienerVulnerableKeyGenerator(16);
RsaKeyPair vulnerablePair = vulnerableGenerator.GenerateKeyPair();
WienerAttackResult result = attack.Attack(vulnerablePair.PublicKey);
if (result.PrivateExponent != vulnerablePair.PrivateKey.Exponent ||
    result.EulerTotient != vulnerablePair.EulerTotient)
{
    throw new InvalidOperationException("Атака Винера не восстановила уязвимый ключ.");
}

Console.WriteLine($"Уязвимый ключ: n={vulnerablePair.PublicKey.Modulus}, " +
    $"e={vulnerablePair.PublicKey.Exponent}, d={vulnerablePair.PrivateKey.Exponent}");
Console.WriteLine($"Восстановлены d={result.PrivateExponent} и φ(n)={result.EulerTotient}");
Console.WriteLine("Подходящие дроби e/n: " +
    string.Join(", ", result.Convergents.Select(fraction =>
        $"{fraction.Numerator}/{fraction.Denominator}")));

string vulnerableMessage = "Секретное сообщение";
byte[] vulnerablePlaintext = Encoding.UTF8.GetBytes(vulnerableMessage);
byte[] vulnerableCiphertext = rsa.Encrypt(vulnerablePlaintext, vulnerablePair.PublicKey);
byte[] recovered = rsa.Decrypt(vulnerableCiphertext,
    new RsaPrivateKey(vulnerablePair.PublicKey.Modulus, result.PrivateExponent!.Value));
if (!recovered.AsSpan().SequenceEqual(vulnerablePlaintext))
    throw new InvalidOperationException("Восстановленная экспонента не расшифровала данные.");
Console.WriteLine($"Исходное сообщение: {vulnerableMessage}");
Console.WriteLine($"Шифртекст (hex): {Convert.ToHexString(vulnerableCiphertext)}");
Console.WriteLine($"Расшифрованное сообщение: {Encoding.UTF8.GetString(recovered)}");

static string Verdict(IPrimalityTest test, BigInteger candidate) =>
    test.IsProbablyPrime(candidate, 0.999) ? "вероятно простое" : "составное";
