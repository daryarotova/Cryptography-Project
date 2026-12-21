using System;
using System.Security.Cryptography;
using CryptoProject.Crypto.Algorithms;

namespace CryptoProject.Crypto.Modes;

public sealed class CbcTransform : IBlockTransform
{
    private readonly IBlockCipher _cipher;
    private readonly bool _encrypting;
    private readonly byte[] _chain;
    private readonly byte[] _buffer;
    private bool _disposed;

    public int BlockSizeBytes => _chain.Length;

    public CbcTransform(
        IBlockCipher cipher,
        ReadOnlySpan<byte> initializationVector,
        bool encrypting)
    {
        ArgumentNullException.ThrowIfNull(cipher);

        if (cipher.BlockSizeBytes <= 0)
        {
            throw new ArgumentException("Block size must be positive.", nameof(cipher));
        }

        if (initializationVector.Length != cipher.BlockSizeBytes)
        {
            throw new ArgumentException(
                "IV must contain exactly one block.",
                nameof(initializationVector));
        }

        _cipher = cipher;
        _encrypting = encrypting;
        _chain = initializationVector.ToArray();
        _buffer = new byte[cipher.BlockSizeBytes];
    }

    public void TransformBlock(ReadOnlySpan<byte> input, Span<byte> output)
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

        input.CopyTo(_buffer);

        try
        {
            if (_encrypting)
            {
                for (int i = 0; i < BlockSizeBytes; i++)
                {
                    _buffer[i] ^= _chain[i];
                }

                _cipher.EncryptBlock(_buffer, output);
                output.CopyTo(_chain);
            }
            else
            {
                _cipher.DecryptBlock(_buffer, output);

                for (int i = 0; i < BlockSizeBytes; i++)
                {
                    output[i] ^= _chain[i];
                }

                _buffer.AsSpan().CopyTo(_chain);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(_buffer);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(_chain);
        CryptographicOperations.ZeroMemory(_buffer);
        _disposed = true;
    }
}