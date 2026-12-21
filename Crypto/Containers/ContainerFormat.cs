using System;

namespace CryptoProject.Crypto.Containers;

public static class ContainerFormat
{
    public static ReadOnlySpan<byte> Signature => "RCFS"u8;

    public const byte Version = 1;
    public const int HeaderSizeBytes = 12;
    public const int SaltSizeBytes = 32;
    public const int AuthenticationTagSizeBytes = 32;

    public const string EncryptionKeyContext = "RCFS/v1/encryption";
    public const string AuthenticationKeyContext = "RCFS/v1/authentication";
}