# Лабораторные работы по криптографии

Учебный проект на C# с лабораторными работами по криптографии.

В `lab1` реализованы блочные шифры **DES** и **DEAL**.

Поддерживаются режимы ECB, CBC, PCBC, CFB, OFB, CTR и Random Delta, а также дополнения Zeros, ANSI X9.23, PKCS#7 и ISO 10126. В проекте есть демонстрация шифрования файлов и набор NUnit-тестов.

## Требования

- .NET SDK 10.0

## Запуск

Из каталога `lab1`:

```bash
# демонстрация DES
dotnet run -- --demo

# демонстрация DEAL
dotnet run -- --deal-demo
```

## Тесты

```bash
dotnet test lab1/CryptographyLab1.Tests/CryptographyLab1.Tests.csproj
```

## Лабораторная работа №2

В `lab2` реализован сервис теории чисел: символы Лежандра и Якоби, алгоритмы
Евклида, возведение в степень по модулю, функции Эйлера и Кармайкла. Также
реализованы вероятностные тесты простоты Ферма, Соловея–Штрассена и Миллера–Рабина.

```bash
dotnet run --project lab2/lab2.csproj
dotnet test lab2/CryptographyLab2.Tests/CryptographyLab2.Tests.csproj
```
