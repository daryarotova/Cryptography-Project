using System;

namespace CryptoProject.Contracts;

public sealed record StoredFileResponse(
    Guid Id,
    string OriginalName,
    string StoragePath,
    long SizeBytes,
    DateTimeOffset UploadedAt);