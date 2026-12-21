namespace CryptoProject.Crypto.Algorithms
{
    public enum CipherAlgorithm : byte
    {
        Rc5 = 1,
        Rc6 = 2
    }
}

namespace CryptoProject.Crypto.Modes
{
    public enum BlockCipherMode : byte
    {
        Cbc = 1,
        Ecb = 2
    }
}

namespace CryptoProject.Crypto.Padding
{
    public enum PaddingKind : byte
    {
        Pkcs7 = 1,
        AnsiX923 = 2
    }
}