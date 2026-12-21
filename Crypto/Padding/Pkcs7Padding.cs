using System;
using System.Security.Cryptography;

namespace CryptoProject.Crypto.Padding;

public sealed class Pkcs7Padding : IBlockPadding
{
    public void Apply(Span<byte> finalBlock, int dataLength)
    {
        if (finalBlock.Length is < 1 or > 255)
        {
            throw new ArgumentException("Block size must be between 1 and 255 bytes.", nameof(finalBlock));
        }

        if (dataLength < 0 || dataLength >= finalBlock.Length)
        {
            throw new ArgumentOutOfRangeException(nameof(dataLength));
        }

        byte paddingLength = (byte)(finalBlock.Length - dataLength);
        finalBlock[dataLength..].Fill(paddingLength);
    }

    public int GetDataLength(ReadOnlySpan<byte> finalBlock)
    {
        if (finalBlock.Length is < 1 or > 255)
        {
            throw new ArgumentException("Block size must be between 1 and 255 bytes.", nameof(finalBlock));
        }

        int paddingLength = finalBlock[^1];

        if (paddingLength < 1 || paddingLength > finalBlock.Length)
        {
            throw new CryptographicException("Invalid padding.");
        }

        int dataLength = finalBlock.Length - paddingLength;
        int difference = 0;

        for (int i = dataLength; i < finalBlock.Length; i++)
        {
            difference |= finalBlock[i] ^ paddingLength;
        }

        if (difference != 0)
        {
            throw new CryptographicException("Invalid padding.");
        }

        return dataLength;
    }
}