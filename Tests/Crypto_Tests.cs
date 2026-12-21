using System.Security.Cryptography;
using CryptoProject.Crypto;
using CryptoProject.Crypto.Algorithms;
using CryptoProject.Crypto.Modes;
using CryptoProject.Crypto.Padding;

internal static class CryptoTests
{
    public static async Task RunAsync()
    {
        var checks = new TestChecks();
        CheckVectors(checks);
        CheckPadding(checks);
        CheckArguments(checks);
        int combinations = 0;
        int roundTrips = 0;
        foreach (var algorithm in new[] { CipherAlgorithm.Rc5, CipherAlgorithm.Rc6 })
        foreach (int word in new[] { 32, 64 })
        foreach (int rounds in algorithm == CipherAlgorithm.Rc5 ? new[] { 12, 16, 20 } : new[] { 20, 24 })
        foreach (int keyLength in new[] { 16, 24, 32 })
        foreach (var mode in new[] { BlockCipherMode.Cbc, BlockCipherMode.Ecb })
        foreach (var padding in new[] { PaddingKind.Pkcs7, PaddingKind.AnsiX923 })
        {
            var parameters = new CipherParameters(algorithm, word, rounds, keyLength, mode, padding);
            byte[] key = Data(keyLength);
            int block = parameters.BlockSizeBytes;
            foreach (int length in new[] { 0, 1, block - 1, block, block + 1, 65535, 65536, 65537 })
            {
                byte[] plain = Data(length);
                using var input = new MemoryStream(plain);
                using var container = new MemoryStream();
                await Encryptor.EncryptAsync(input, container, key, parameters);
                long expectedLength = 12 + 32 + parameters.InitializationVectorSizeBytes +
                    (length / block + 1L) * block + 32;
                checks.That(container.Length == expectedLength, "container length and full-block padding");
                container.Position = 0;
                using var output = new MemoryStream();
                var restored = await Encryptor.DecryptAsync(container, output, key);
                checks.That(output.ToArray().SequenceEqual(plain), "file round trip");
                checks.That(restored == parameters, "parameters preserved");
                checks.That(input.CanRead && container.CanWrite && output.CanWrite, "caller owns streams");
                roundTrips++;
            }
            combinations++;
        }
        await CheckRejectedContainersAsync(checks);
        Console.WriteLine($"PASS Crypto: {checks.Count} assertions; 9 known-answer cases; {combinations} parameter combinations; {roundTrips} round trips.");
    }

    private static void CheckVectors(TestChecks checks)
    {
        using (var cipher = new RC5(new byte[16]))
            Vector(checks, cipher, new byte[8], Convert.FromHexString("21A5DBEE154B8F6D"));

        foreach (var (rounds, expected) in new[] { (12, "294DDB46B3278D60"), (16, "DAD6BDA9DFE8F7E8") })
        {
            using var cipher = new RC5(Convert.FromHexString("01020304050607081020304050607080"), 32, rounds);
            using var encrypt = new CbcTransform(cipher, Convert.FromHexString("0102030405060708"), true);
            using var decrypt = new CbcTransform(cipher, Convert.FromHexString("0102030405060708"), false);
            byte[] plain = Convert.FromHexString("1020304050607080");
            byte[] actual = new byte[8];
            encrypt.TransformBlock(plain, actual);
            checks.That(Convert.ToHexString(actual) == expected, "RC5-CBC known answer");
            decrypt.TransformBlock(actual, actual);
            checks.That(actual.SequenceEqual(plain), "RC5-CBC in-place decryption");
        }

        var vectors = new[]
        {
            (new string('0', 32), new string('0', 32), "8FC3A53656B1F778C129DF4E9848A41E"),
            ("0123456789ABCDEF0112233445566778", "02132435465768798A9BACBDCEDFE0F1", "524E192F4715C6231F51F6367EA43F18"),
            (new string('0', 48), new string('0', 32), "6CD61BCB190B30384E8A3F168690AE82"),
            ("0123456789ABCDEF0112233445566778899AABBCCDDEEFF0", "02132435465768798A9BACBDCEDFE0F1", "688329D019E505041E52E92AF95291D4"),
            (new string('0', 64), new string('0', 32), "8F5FBD0510D15FA893FA3FDA6E857EC2"),
            ("0123456789ABCDEF0112233445566778899AABBCCDDEEFF01032547698BADCFE", "02132435465768798A9BACBDCEDFE0F1", "C8241816F0D7E48920AD16A1674E5D48")
        };
        foreach (var (key, plain, expected) in vectors)
        {
            using var cipher = new RC6(Convert.FromHexString(key));
            Vector(checks, cipher, Convert.FromHexString(plain), Convert.FromHexString(expected));
        }
    }

    private static void Vector(TestChecks checks, IBlockCipher cipher, byte[] plain, byte[] expected)
    {
        byte[] actual = new byte[plain.Length];
        cipher.EncryptBlock(plain, actual);
        checks.That(actual.SequenceEqual(expected), "block encryption known answer");
        cipher.DecryptBlock(expected, actual);
        checks.That(actual.SequenceEqual(plain), "block decryption known answer");
        plain.CopyTo(actual, 0);
        cipher.EncryptBlock(actual, actual);
        checks.That(actual.SequenceEqual(expected), "in-place encryption");
        cipher.DecryptBlock(actual, actual);
        checks.That(actual.SequenceEqual(plain), "in-place decryption");
    }

    private static void CheckPadding(TestChecks checks)
    {
        foreach (IBlockPadding padding in new IBlockPadding[] { new Pkcs7Padding(), new AnsiX923Padding() })
        foreach (int size in new[] { 8, 16, 32 })
        {
            for (int length = 0; length < size; length++)
            {
                byte[] block = Enumerable.Repeat((byte)0xA5, size).ToArray();
                padding.Apply(block, length);
                checks.That(block.Take(length).All(b => b == 0xA5), "padding preserves data");
                checks.That(block[^1] == size - length, "padding length byte");
                byte expected = padding is Pkcs7Padding ? (byte)(size - length) : (byte)0;
                checks.That(block.Skip(length).Take(size - length - 1).All(b => b == expected), "padding bytes");
                checks.That(padding.GetDataLength(block) == length, "padding removal");
            }
            foreach (byte value in new byte[] { 0, (byte)(size + 1) })
            {
                byte[] block = new byte[size];
                block[^1] = value;
                checks.Throws<CryptographicException>(() => padding.GetDataLength(block));
            }
            byte[] damaged = new byte[size];
            padding.Apply(damaged, 0);
            damaged[0] ^= 1;
            checks.Throws<CryptographicException>(() => padding.GetDataLength(damaged));
        }
    }

    private static void CheckArguments(TestChecks checks)
    {
        checks.Throws<ArgumentException>(() => new RC5(new byte[15]));
        checks.Throws<ArgumentException>(() => new RC6(new byte[15]));
        checks.Throws<ArgumentOutOfRangeException>(() => new RC5(new byte[16], 16));
        checks.Throws<ArgumentOutOfRangeException>(() => new RC6(new byte[16], 16));
        checks.Throws<ArgumentOutOfRangeException>(() => new RC5(new byte[16], 32, 13));
        checks.Throws<ArgumentOutOfRangeException>(() => new RC6(new byte[16], 32, 12));
        foreach (IBlockCipher cipher in new IBlockCipher[] { new RC5(new byte[16]), new RC6(new byte[16]) })
        {
            using (cipher)
            {
                int size = cipher.BlockSizeBytes;
                checks.Throws<ArgumentException>(() => cipher.EncryptBlock(new byte[size - 1], new byte[size]));
                checks.Throws<ArgumentException>(() => cipher.DecryptBlock(new byte[size], new byte[size - 1]));
                checks.Throws<ArgumentException>(() => new CbcTransform(cipher, new byte[size - 1], true));
                cipher.Dispose();
                checks.Throws<ObjectDisposedException>(() => cipher.EncryptBlock(new byte[size], new byte[size]));
            }
        }
    }

    private static async Task CheckRejectedContainersAsync(TestChecks checks)
    {
        foreach (var algorithm in new[] { CipherAlgorithm.Rc5, CipherAlgorithm.Rc6 })
        foreach (var mode in new[] { BlockCipherMode.Cbc, BlockCipherMode.Ecb })
        foreach (var padding in new[] { PaddingKind.Pkcs7, PaddingKind.AnsiX923 })
        {
            byte[] key = Data(32);
            var parameters = new CipherParameters(algorithm, 64, 20, 32, mode, padding);
            using var source = new MemoryStream(Data(99));
            using var encrypted = new MemoryStream();
            await Encryptor.EncryptAsync(source, encrypted, key, parameters);
            byte[] container = encrypted.ToArray();
            byte[] wrongKey = key.ToArray();
            wrongKey[0] ^= 1;
            await Reject(container, wrongKey);
            foreach (int offset in new[] { 0, 4, 5, 12, 44, container.Length - 33, container.Length - 1 })
            {
                byte[] damaged = container.ToArray();
                damaged[offset] ^= 1;
                await Reject(damaged, key);
            }
            foreach (int length in new[] { 0, 11, 12, container.Length - 1, container.Length - parameters.BlockSizeBytes })
                await Reject(container[..length], key);
            await Reject(container.Concat(new byte[] { 0 }).ToArray(), key);

            using var canceled = new CancellationTokenSource();
            canceled.Cancel();
            using var input = new MemoryStream(container);
            using var output = new MemoryStream();
            await checks.ThrowsAsync<OperationCanceledException>(() => Encryptor.DecryptAsync(input, output, key, canceled.Token));
            checks.That(output.Length == 0, "canceled decryption writes nothing");

            async Task Reject(byte[] bytes, byte[] suppliedKey)
            {
                using var input = new MemoryStream(bytes);
                using var output = new MemoryStream();
                byte[] marker = [7, 8, 9];
                output.Write(marker);
                bool rejected = false;
                try
                {
                    await Encryptor.DecryptAsync(input, output, suppliedKey);
                }
                catch (Exception ex) when (ex is CryptographicException or InvalidDataException or EndOfStreamException)
                {
                    rejected = true;
                }
                checks.That(rejected, "invalid container rejected");
                checks.That(output.ToArray().SequenceEqual(marker) && output.Position == marker.Length,
                    "invalid container leaves output unchanged");
            }
        }
    }

    private static byte[] Data(int length) => Enumerable.Range(0, length)
        .Select(i => (byte)((i * 73 + 19) & 255)).ToArray();
}

internal sealed class TestChecks
{
    public int Count { get; private set; }

    public void That(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException("FAIL: " + message);
        Count++;
    }

    public void Throws<T>(Action action) where T : Exception
    {
        try { action(); }
        catch (T) { Count++; return; }
        throw new InvalidOperationException("Expected " + typeof(T).Name);
    }

    public async Task ThrowsAsync<T>(Func<Task> action) where T : Exception
    {
        try { await action(); }
        catch (T) { Count++; return; }
        throw new InvalidOperationException("Expected " + typeof(T).Name);
    }
}