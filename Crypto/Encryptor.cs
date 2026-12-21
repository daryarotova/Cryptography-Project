using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using CryptoProject.Crypto.Algorithms;
using CryptoProject.Crypto.Containers;
using CryptoProject.Crypto.Modes;
using CryptoProject.Crypto.Padding;

namespace CryptoProject.Crypto;

public static class Encryptor
{
    private const int BufferSize = 64 * 1024;

    public static async Task EncryptAsync(
        Stream input,
        Stream output,
        ReadOnlyMemory<byte> key,
        CipherParameters parameters,
        CancellationToken cancellationToken = default)
    {
        ValidateStreams(input, output);
        ArgumentNullException.ThrowIfNull(parameters);
        ValidateKey(key.Length);

        if (key.Length != parameters.KeySizeBytes)
        {
            throw new ArgumentException("Key size does not match the parameters.", nameof(key));
        }

        cancellationToken.ThrowIfCancellationRequested();

        byte[] header = ContainerHeader.Create(parameters);
        using var keys = new ContainerKeys(
            key.Span,
            header.AsSpan(ContainerFormat.HeaderSizeBytes, ContainerFormat.SaltSizeBytes));

        using IBlockCipher cipher = CreateCipher(parameters, keys.EncryptionKey);
        using IBlockTransform mode = CreateMode(
            cipher, parameters.Mode, header.AsSpan(IvOffset), true);

        IBlockPadding padding = CreatePadding(parameters.Padding);
        using var hmac = IncrementalHash.CreateHMAC(
            HashAlgorithmName.SHA256, keys.AuthenticationKey);

        byte[] buffer = new byte[BufferSize];

        try
        {
            hmac.AppendData(header);
            await output.WriteAsync(header, cancellationToken);

            while (true)
            {
                int count = await input.ReadAtLeastAsync(
                    buffer, buffer.Length, false, cancellationToken);

                bool final = count < buffer.Length;

                if (final)
                {
                    int remainder = count % cipher.BlockSizeBytes;
                    int offset = count - remainder;

                    padding.Apply(
                        buffer.AsSpan(offset, cipher.BlockSizeBytes),
                        remainder);

                    count = offset + cipher.BlockSizeBytes;
                }

                TransformBlocks(mode, buffer, count, cancellationToken);
                hmac.AppendData(buffer.AsSpan(0, count));

                await output.WriteAsync(
                    buffer.AsMemory(0, count),
                    cancellationToken);

                if (final)
                {
                    break;
                }
            }

            byte[] tag = hmac.GetHashAndReset();
            await output.WriteAsync(tag, cancellationToken);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    public static async Task<CipherParameters> DecryptAsync(
        Stream input,
        Stream output,
        ReadOnlyMemory<byte> key,
        CancellationToken cancellationToken = default)
    {
        ValidateStreams(input, output);
        ValidateKey(key.Length);
        cancellationToken.ThrowIfCancellationRequested();

        byte[] keyCopy = key.ToArray();
        byte[] buffer = new byte[BufferSize];

        try
        {
            await using FileStream temporary = CreateTemporaryFile();

            await input.CopyToAsync(
                temporary, BufferSize, cancellationToken);

            temporary.Position = 0;

            byte[] prefix = new byte[ContainerFormat.HeaderSizeBytes];
            await temporary.ReadExactlyAsync(prefix, cancellationToken);

            CipherParameters parameters = ContainerHeader.Parse(prefix);

            if (keyCopy.Length != parameters.KeySizeBytes)
            {
                throw new CryptographicException(
                    "Key size does not match the container.");
            }

            byte[] header = new byte[
                IvOffset + parameters.InitializationVectorSizeBytes];

            prefix.CopyTo(header, 0);

            await temporary.ReadExactlyAsync(
                header.AsMemory(prefix.Length),
                cancellationToken);

            long ciphertextLength = temporary.Length - header.Length -
                ContainerFormat.AuthenticationTagSizeBytes;

            if (ciphertextLength <= 0 ||
                ciphertextLength % parameters.BlockSizeBytes != 0)
            {
                throw new InvalidDataException("Invalid ciphertext length.");
            }

            using var keys = new ContainerKeys(
                keyCopy,
                header.AsSpan(
                    ContainerFormat.HeaderSizeBytes,
                    ContainerFormat.SaltSizeBytes));

            await VerifyTagAsync(
                temporary,
                keys.AuthenticationKey,
                buffer,
                cancellationToken);

            using IBlockCipher cipher = CreateCipher(
                parameters, keys.EncryptionKey);

            IBlockPadding padding = CreatePadding(parameters.Padding);

            byte[] iv = header.AsSpan(IvOffset).ToArray();
            byte[] previous = iv.ToArray();
            int blockSize = cipher.BlockSizeBytes;

            temporary.Position = header.Length + ciphertextLength - blockSize;

            if (parameters.Mode == BlockCipherMode.Cbc &&
                ciphertextLength > blockSize)
            {
                temporary.Position -= blockSize;

                await temporary.ReadExactlyAsync(
                    previous, cancellationToken);
            }

            await temporary.ReadExactlyAsync(
                buffer.AsMemory(0, blockSize),
                cancellationToken);

            using (IBlockTransform lastMode = CreateMode(
                cipher, parameters.Mode, previous, false))
            {
                lastMode.TransformBlock(
                    buffer.AsSpan(0, blockSize),
                    buffer.AsSpan(0, blockSize));
            }

            int lastDataLength = padding.GetDataLength(
                buffer.AsSpan(0, blockSize));

            temporary.Position = header.Length;

            using IBlockTransform mode = CreateMode(
                cipher, parameters.Mode, iv, false);

            long remaining = ciphertextLength;

            while (remaining > 0)
            {
                int count = (int)Math.Min(buffer.Length, remaining);

                await temporary.ReadExactlyAsync(
                    buffer.AsMemory(0, count),
                    cancellationToken);

                TransformBlocks(mode, buffer, count, cancellationToken);
                remaining -= count;

                int outputCount = remaining == 0
                    ? count - blockSize + lastDataLength
                    : count;

                await output.WriteAsync(
                    buffer.AsMemory(0, outputCount),
                    cancellationToken);
            }

            return parameters;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static int IvOffset =>
        ContainerFormat.HeaderSizeBytes + ContainerFormat.SaltSizeBytes;

    private static async Task VerifyTagAsync(
        FileStream input,
        byte[] key,
        byte[] buffer,
        CancellationToken cancellationToken)
    {
        using var hmac = IncrementalHash.CreateHMAC(
            HashAlgorithmName.SHA256, key);

        input.Position = 0;
        long remaining = input.Length -
            ContainerFormat.AuthenticationTagSizeBytes;

        while (remaining > 0)
        {
            int count = (int)Math.Min(buffer.Length, remaining);

            await input.ReadExactlyAsync(
                buffer.AsMemory(0, count),
                cancellationToken);

            hmac.AppendData(buffer.AsSpan(0, count));
            remaining -= count;
        }

        byte[] storedTag = new byte[
            ContainerFormat.AuthenticationTagSizeBytes];

        await input.ReadExactlyAsync(storedTag, cancellationToken);

        byte[] actualTag = hmac.GetHashAndReset();

        if (!CryptographicOperations.FixedTimeEquals(storedTag, actualTag))
        {
            throw new CryptographicException(
                "Container authentication failed.");
        }
    }

    private static void TransformBlocks(
        IBlockTransform mode,
        byte[] buffer,
        int count,
        CancellationToken cancellationToken)
    {
        for (int offset = 0; offset < count; offset += mode.BlockSizeBytes)
        {
            cancellationToken.ThrowIfCancellationRequested();

            Span<byte> block = buffer.AsSpan(offset, mode.BlockSizeBytes);
            mode.TransformBlock(block, block);
        }
    }

    private static IBlockCipher CreateCipher(
        CipherParameters parameters,
        byte[] key) => parameters.Algorithm switch
        {
            CipherAlgorithm.Rc5 => new RC5(
                key, parameters.WordSizeBits, parameters.Rounds),

            CipherAlgorithm.Rc6 => new RC6(
                key, parameters.WordSizeBits, parameters.Rounds),

            _ => throw new ArgumentOutOfRangeException(nameof(parameters))
        };

    private static IBlockTransform CreateMode(
        IBlockCipher cipher,
        BlockCipherMode mode,
        ReadOnlySpan<byte> iv,
        bool encrypting) => mode switch
        {
            BlockCipherMode.Cbc => new CbcTransform(cipher, iv, encrypting),
            BlockCipherMode.Ecb => new EcbTransform(cipher, encrypting),
            _ => throw new ArgumentOutOfRangeException(nameof(mode))
        };

    private static IBlockPadding CreatePadding(
        PaddingKind padding) => padding switch
        {
            PaddingKind.Pkcs7 => new Pkcs7Padding(),
            PaddingKind.AnsiX923 => new AnsiX923Padding(),
            _ => throw new ArgumentOutOfRangeException(nameof(padding))
        };

    private static FileStream CreateTemporaryFile()
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.ReadWrite,
            Share = FileShare.None,
            BufferSize = BufferSize,
            Options = FileOptions.Asynchronous |
                FileOptions.DeleteOnClose |
                FileOptions.SequentialScan
        };

        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode =
                UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        string path = Path.Combine(
            Path.GetTempPath(), Path.GetRandomFileName());

        return new FileStream(path, options);
    }

    private static void ValidateStreams(Stream input, Stream output)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);

        if (ReferenceEquals(input, output))
        {
            throw new ArgumentException(
                "Input and output must be different streams.");
        }

        if (!input.CanRead)
        {
            throw new ArgumentException(
                "Input must be readable.", nameof(input));
        }

        if (!output.CanWrite)
        {
            throw new ArgumentException(
                "Output must be writable.", nameof(output));
        }
    }

    private static void ValidateKey(int length)
    {
        if (length is not (16 or 24 or 32))
        {
            throw new ArgumentException(
                "Key must contain 16, 24 or 32 bytes.", "key");
        }
    }
}