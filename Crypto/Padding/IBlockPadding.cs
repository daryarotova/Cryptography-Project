using System;

namespace CryptoProject.Crypto.Padding;

public interface IBlockPadding
{
    void Apply(
        Span<byte> finalBlock,
        int dataLength);

    int GetDataLength(
        ReadOnlySpan<byte> finalBlock);
}