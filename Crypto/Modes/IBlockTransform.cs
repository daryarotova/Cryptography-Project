using System;

namespace CryptoProject.Crypto.Modes;

public interface IBlockTransform : IDisposable
{
    int BlockSizeBytes { get; }

    void TransformBlock(ReadOnlySpan<byte> input, Span<byte> output);
}