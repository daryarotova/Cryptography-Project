using System;
using System.IO;
using System.Security.Cryptography;
using CryptoProject.Crypto.Algorithms;
using CryptoProject.Crypto.Modes;
using CryptoProject.Crypto.Padding;

namespace CryptoProject.Crypto.Containers;

internal static class ContainerHeader
{
    public static byte[] Create(CipherParameters parameters)
    {
        byte[] header = new byte[
            ContainerFormat.HeaderSizeBytes +
            ContainerFormat.SaltSizeBytes +
            parameters.InitializationVectorSizeBytes];

        ContainerFormat.Signature.CopyTo(header);
        header[4] = ContainerFormat.Version;
        header[5] = (byte)parameters.Algorithm;
        header[6] = (byte)parameters.WordSizeBits;
        header[7] = (byte)parameters.Rounds;
        header[8] = (byte)parameters.KeySizeBytes;
        header[9] = (byte)parameters.Mode;
        header[10] = (byte)parameters.Padding;
        header[11] = (byte)parameters.InitializationVectorSizeBytes;

        RandomNumberGenerator.Fill(header.AsSpan(ContainerFormat.HeaderSizeBytes));
        return header;
    }

    public static CipherParameters Parse(ReadOnlySpan<byte> prefix)
    {
        if (prefix.Length != ContainerFormat.HeaderSizeBytes ||
            !prefix[..4].SequenceEqual(ContainerFormat.Signature))
        {
            throw new InvalidDataException("Invalid container signature.");
        }

        if (prefix[4] != ContainerFormat.Version)
        {
            throw new InvalidDataException("Unsupported container version.");
        }

        CipherParameters parameters;

        try
        {
            parameters = new CipherParameters(
                (CipherAlgorithm)prefix[5],
                prefix[6],
                prefix[7],
                prefix[8],
                (BlockCipherMode)prefix[9],
                (PaddingKind)prefix[10]);
        }
        catch (ArgumentException exception)
        {
            throw new InvalidDataException("Invalid container parameters.", exception);
        }

        if (prefix[11] != parameters.InitializationVectorSizeBytes)
        {
            throw new InvalidDataException("Invalid IV size.");
        }

        return parameters;
    }
}