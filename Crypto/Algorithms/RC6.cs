using System;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace CryptoProject.Crypto.Algorithms;

public sealed class RC6 : IBlockCipher
{
    private readonly int _wordSizeBits;
    private readonly int _wordSizeBytes;
    private readonly int _rounds;
    private readonly ulong _wordMask;
    private readonly ulong[] _roundKeys;
    private bool _disposed;

    public int BlockSizeBytes => 4 * _wordSizeBytes;

    public RC6(ReadOnlySpan<byte> key, int wordSizeBits = 32, int rounds = 20)
    {
        if (wordSizeBits is not (32 or 64))
        {
            throw new ArgumentOutOfRangeException(nameof(wordSizeBits));
        }

        if (rounds is not (20 or 24))
        {
            throw new ArgumentOutOfRangeException(nameof(rounds));
        }

        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException("Key must contain 16, 24 or 32 bytes.", nameof(key));
        }

        _wordSizeBits = wordSizeBits;
        _wordSizeBytes = wordSizeBits / 8;
        _rounds = rounds;
        _wordMask = wordSizeBits == 32 ? uint.MaxValue : ulong.MaxValue;
        _roundKeys = new ulong[2 * rounds + 4];

        ExpandKey(key);
    }

    public void EncryptBlock(ReadOnlySpan<byte> plaintext, Span<byte> ciphertext)
    {
        ValidateBuffers(plaintext, ciphertext);

        ulong a = ReadWord(plaintext);
        ulong b = ReadWord(plaintext[_wordSizeBytes..]);
        ulong c = ReadWord(plaintext[(2 * _wordSizeBytes)..]);
        ulong d = ReadWord(plaintext[(3 * _wordSizeBytes)..]);

        b = Add(b, _roundKeys[0]);
        d = Add(d, _roundKeys[1]);

        for (int i = 1; i <= _rounds; i++)
        {
            ulong t = Mix(b);
            ulong u = Mix(d);

            a = Add(RotateLeft(a ^ t, u), _roundKeys[2 * i]);
            c = Add(RotateLeft(c ^ u, t), _roundKeys[2 * i + 1]);

            (a, b, c, d) = (b, c, d, a);
        }

        a = Add(a, _roundKeys[2 * _rounds + 2]);
        c = Add(c, _roundKeys[2 * _rounds + 3]);

        WriteWord(ciphertext, a);
        WriteWord(ciphertext[_wordSizeBytes..], b);
        WriteWord(ciphertext[(2 * _wordSizeBytes)..], c);
        WriteWord(ciphertext[(3 * _wordSizeBytes)..], d);
    }

    public void DecryptBlock(ReadOnlySpan<byte> ciphertext, Span<byte> plaintext)
    {
        ValidateBuffers(ciphertext, plaintext);

        ulong a = ReadWord(ciphertext);
        ulong b = ReadWord(ciphertext[_wordSizeBytes..]);
        ulong c = ReadWord(ciphertext[(2 * _wordSizeBytes)..]);
        ulong d = ReadWord(ciphertext[(3 * _wordSizeBytes)..]);

        c = Subtract(c, _roundKeys[2 * _rounds + 3]);
        a = Subtract(a, _roundKeys[2 * _rounds + 2]);

        for (int i = _rounds; i >= 1; i--)
        {
            (a, b, c, d) = (d, a, b, c);

            ulong u = Mix(d);
            ulong t = Mix(b);

            c = RotateRight(Subtract(c, _roundKeys[2 * i + 1]), t) ^ u;
            a = RotateRight(Subtract(a, _roundKeys[2 * i]), u) ^ t;
        }

        d = Subtract(d, _roundKeys[1]);
        b = Subtract(b, _roundKeys[0]);

        WriteWord(plaintext, a);
        WriteWord(plaintext[_wordSizeBytes..], b);
        WriteWord(plaintext[(2 * _wordSizeBytes)..], c);
        WriteWord(plaintext[(3 * _wordSizeBytes)..], d);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_roundKeys.AsSpan()));
        _disposed = true;
    }

    private void ExpandKey(ReadOnlySpan<byte> key)
    {
        int wordCount = (key.Length + _wordSizeBytes - 1) / _wordSizeBytes;
        Span<ulong> words = stackalloc ulong[wordCount];
        words.Clear();

        try
        {
            for (int i = 0; i < key.Length; i++)
            {
                words[i / _wordSizeBytes] |=
                    (ulong)key[i] << (8 * (i % _wordSizeBytes));
            }

            ulong p = _wordSizeBits == 32
                ? 0xB7E15163UL
                : 0xB7E151628AED2A6BUL;

            ulong q = _wordSizeBits == 32
                ? 0x9E3779B9UL
                : 0x9E3779B97F4A7C15UL;

            _roundKeys[0] = p;

            for (int i = 1; i < _roundKeys.Length; i++)
            {
                _roundKeys[i] = Add(_roundKeys[i - 1], q);
            }

            ulong a = 0;
            ulong b = 0;
            int keyIndex = 0;
            int wordIndex = 0;
            int iterations = 3 * Math.Max(_roundKeys.Length, words.Length);

            for (int i = 0; i < iterations; i++)
            {
                a = RotateLeft(Add(Add(_roundKeys[keyIndex], a), b), 3);
                _roundKeys[keyIndex] = a;

                b = RotateLeft(Add(Add(words[wordIndex], a), b), Add(a, b));
                words[wordIndex] = b;

                keyIndex = (keyIndex + 1) % _roundKeys.Length;
                wordIndex = (wordIndex + 1) % words.Length;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(words));
        }
    }

    private ulong Add(ulong left, ulong right) =>
        unchecked(left + right) & _wordMask;

    private ulong Subtract(ulong left, ulong right) =>
        unchecked(left - right) & _wordMask;

    private ulong Multiply(ulong left, ulong right) =>
        unchecked(left * right) & _wordMask;

    private ulong Mix(ulong value)
    {
        ulong product = Multiply(value, Add(Add(value, value), 1));
        return RotateLeft(product, _wordSizeBits == 32 ? 5UL : 6UL);
    }

    private ulong RotateLeft(ulong value, ulong amount)
    {
        int shift = (int)(amount & (ulong)(_wordSizeBits - 1));

        return shift == 0
            ? value
            : ((value << shift) | (value >> (_wordSizeBits - shift))) & _wordMask;
    }

    private ulong RotateRight(ulong value, ulong amount)
    {
        int shift = (int)(amount & (ulong)(_wordSizeBits - 1));

        return shift == 0
            ? value
            : ((value >> shift) | (value << (_wordSizeBits - shift))) & _wordMask;
    }

    private ulong ReadWord(ReadOnlySpan<byte> source) =>
        _wordSizeBits == 32
            ? BinaryPrimitives.ReadUInt32LittleEndian(source)
            : BinaryPrimitives.ReadUInt64LittleEndian(source);

    private void WriteWord(Span<byte> destination, ulong value)
    {
        if (_wordSizeBits == 32)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(destination, (uint)value);
        }
        else
        {
            BinaryPrimitives.WriteUInt64LittleEndian(destination, value);
        }
    }

    private void ValidateBuffers(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (input.Length != BlockSizeBytes)
        {
            throw new ArgumentException("Input must contain exactly one block.", nameof(input));
        }

        if (output.Length != BlockSizeBytes)
        {
            throw new ArgumentException("Output must contain exactly one block.", nameof(output));
        }
    }
}