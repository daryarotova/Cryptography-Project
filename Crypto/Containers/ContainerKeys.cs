using System;
using System.Security.Cryptography;
using System.Text;

namespace CryptoProject.Crypto.Containers;

internal sealed class ContainerKeys : IDisposable
{
    public byte[] EncryptionKey { get; }
    public byte[] AuthenticationKey { get; }

    public ContainerKeys(ReadOnlySpan<byte> key, ReadOnlySpan<byte> salt)
    {
        EncryptionKey = new byte[key.Length];
        AuthenticationKey = new byte[ContainerFormat.AuthenticationTagSizeBytes];

        try
        {
            HKDF.DeriveKey(
                HashAlgorithmName.SHA256,
                key,
                EncryptionKey,
                salt,
                Encoding.UTF8.GetBytes(ContainerFormat.EncryptionKeyContext));

            HKDF.DeriveKey(
                HashAlgorithmName.SHA256,
                key,
                AuthenticationKey,
                salt,
                Encoding.UTF8.GetBytes(ContainerFormat.AuthenticationKeyContext));
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(EncryptionKey);
        CryptographicOperations.ZeroMemory(AuthenticationKey);
    }
}