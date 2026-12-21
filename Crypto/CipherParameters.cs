using System;
using CryptoProject.Crypto.Algorithms;
using CryptoProject.Crypto.Modes;
using CryptoProject.Crypto.Padding;

namespace CryptoProject.Crypto;

public sealed record CipherParameters
{
    public CipherAlgorithm Algorithm { get; }
    public int WordSizeBits { get; }
    public int Rounds { get; }
    public int KeySizeBytes { get; }
    public BlockCipherMode Mode { get; }
    public PaddingKind Padding { get; }

    public int BlockSizeBytes =>
        Algorithm == CipherAlgorithm.Rc5
            ? 2 * (WordSizeBits / 8)
            : 4 * (WordSizeBits / 8);

    public int InitializationVectorSizeBytes =>
        Mode == BlockCipherMode.Cbc ? BlockSizeBytes : 0;

    public CipherParameters(
        CipherAlgorithm algorithm,
        int wordSizeBits,
        int rounds,
        int keySizeBytes,
        BlockCipherMode mode,
        PaddingKind padding)
    {
        if (algorithm is not (CipherAlgorithm.Rc5 or CipherAlgorithm.Rc6))
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm));
        }

        if (wordSizeBits is not (32 or 64))
        {
            throw new ArgumentOutOfRangeException(nameof(wordSizeBits));
        }

        bool validRounds = algorithm switch
        {
            CipherAlgorithm.Rc5 => rounds is 12 or 16 or 20,
            CipherAlgorithm.Rc6 => rounds is 20 or 24,
            _ => false
        };

        if (!validRounds)
        {
            throw new ArgumentOutOfRangeException(nameof(rounds));
        }

        if (keySizeBytes is not (16 or 24 or 32))
        {
            throw new ArgumentOutOfRangeException(nameof(keySizeBytes));
        }

        if (mode is not (BlockCipherMode.Cbc or BlockCipherMode.Ecb))
        {
            throw new ArgumentOutOfRangeException(nameof(mode));
        }

        if (padding is not (PaddingKind.Pkcs7 or PaddingKind.AnsiX923))
        {
            throw new ArgumentOutOfRangeException(nameof(padding));
        }

        Algorithm = algorithm;
        WordSizeBits = wordSizeBits;
        Rounds = rounds;
        KeySizeBytes = keySizeBytes;
        Mode = mode;
        Padding = padding;
    }
}