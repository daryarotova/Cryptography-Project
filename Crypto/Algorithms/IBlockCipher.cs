using System;

namespace CryptoProject.Crypto.Algorithms;

public interface IBlockCipher : IDisposable
{
    int BlockSizeBytes { get; }

    void EncryptBlock(
        ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext);

    void DecryptBlock(
        ReadOnlySpan<byte> ciphertext,
        Span<byte> plaintext);
}