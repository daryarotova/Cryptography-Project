using System;
using CryptoProject.Crypto.Algorithms;

namespace CryptoProject.Crypto.Modes;

public sealed class EcbTransform : IBlockTransform
{
    private readonly IBlockCipher _cipher;
    private readonly bool _encrypting;
    private bool _disposed;

    public int BlockSizeBytes { get; }

    public EcbTransform(IBlockCipher cipher, bool encrypting)
    {
        ArgumentNullException.ThrowIfNull(cipher);

        if (cipher.BlockSizeBytes <= 0)
        {
            throw new ArgumentException("Block size must be positive.", nameof(cipher));
        }

        _cipher = cipher;
        _encrypting = encrypting;
        BlockSizeBytes = cipher.BlockSizeBytes;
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

        if (_encrypting)
        {
            _cipher.EncryptBlock(input, output);
        }
        else
        {
            _cipher.DecryptBlock(input, output);
        }
    }

    public void Dispose()
    {
        _disposed = true;
    }
}