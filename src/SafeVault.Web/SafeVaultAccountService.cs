using System.Text;

namespace SafeVault.Web;

public sealed record RegistrationResult(bool Succeeded, string? Error);

public sealed class SafeVaultAccountService(
    SqliteAccountRepository accounts,
    BCryptPasswordHasher passwordHasher)
{
    public async Task<RegistrationResult> RegisterUserAsync(
        string? username,
        string? email,
        string? password,
        CancellationToken cancellationToken = default)
    {
        if (!UserInputValidator.TryValidate(username, email, out var inputError))
        {
            return new RegistrationResult(false, inputError);
        }

        if (!TryValidatePassword(password, out var passwordError))
        {
            return new RegistrationResult(false, passwordError);
        }

        var passwordHash = passwordHasher.Hash(password!);
        var created = await accounts.TryCreateAsync(
            username!,
            email!,
            passwordHash,
            SafeVaultRoles.User,
            cancellationToken);
        return created
            ? new RegistrationResult(true, null)
            : new RegistrationResult(false, "That username is already in use.");
    }

    public async Task<SafeVaultAccount?> AuthenticateAsync(
        string? username,
        string? password,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(username) ||
            string.IsNullOrEmpty(password) ||
            Encoding.UTF8.GetByteCount(password) > 72)
        {
            return null;
        }

        var account = await accounts.FindByUsernameAsync(username, cancellationToken);
        if (account is null || !passwordHasher.Verify(password, account.PasswordHash))
        {
            return null;
        }

        return account;
    }

    public async Task<bool> TryBootstrapAdminAsync(
        string username,
        string email,
        string password,
        CancellationToken cancellationToken = default)
    {
        if (!UserInputValidator.TryValidate(username, email, out _) ||
            !TryValidatePassword(password, out _))
        {
            return false;
        }

        var existingAccount = await accounts.FindByUsernameAsync(username, cancellationToken);
        if (existingAccount is not null)
        {
            return string.Equals(existingAccount.Role, SafeVaultRoles.Admin, StringComparison.Ordinal);
        }

        return await accounts.TryCreateAsync(
            username,
            email,
            passwordHasher.Hash(password),
            SafeVaultRoles.Admin,
            cancellationToken);
    }

    private static bool TryValidatePassword(string? password, out string? error)
    {
        if (password is null || Encoding.UTF8.GetByteCount(password) < 12)
        {
            error = "Password must contain at least 12 UTF-8 bytes.";
            return false;
        }

        if (Encoding.UTF8.GetByteCount(password) > 72)
        {
            error = "Password must not exceed 72 UTF-8 bytes.";
            return false;
        }

        error = null;
        return true;
    }
}
