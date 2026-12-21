using Microsoft.EntityFrameworkCore;

namespace CryptoProject.Server.Data;

public sealed class UserAccount
{
    public Guid Id { get; set; }
    public string Login { get; set; } = "";
    public string NormalizedLogin { get; set; } = "";
    public string PasswordHash { get; set; } = "";
}

public sealed class UserSession
{
    public string TokenHash { get; set; } = "";
    public Guid UserId { get; set; }
    public long ExpiresAt { get; set; }
}

public sealed class StoredFile
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public string OriginalName { get; set; } = "";
    public long SizeBytes { get; set; }
    public long UploadedAt { get; set; }
}

public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<UserAccount> Users => Set<UserAccount>();
    public DbSet<UserSession> Sessions => Set<UserSession>();
    public DbSet<StoredFile> Files => Set<StoredFile>();

    protected override void OnModelCreating(ModelBuilder model)
    {
        model.Entity<UserAccount>().HasIndex(x => x.NormalizedLogin).IsUnique();
        model.Entity<UserSession>().HasKey(x => x.TokenHash);
        model.Entity<UserSession>().HasIndex(x => x.ExpiresAt);
        model.Entity<UserSession>().HasOne<UserAccount>().WithMany()
            .HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        model.Entity<StoredFile>().HasIndex(x => x.UserId);
        model.Entity<StoredFile>().HasOne<UserAccount>().WithMany()
            .HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
    }
}