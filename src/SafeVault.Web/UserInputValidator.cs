using System.Net.Mail;
using System.Text.RegularExpressions;

namespace SafeVault.Web;

public static class UserInputValidator
{
    private static readonly Regex UsernamePattern = new(
        @"\A[\p{L}\p{Nd}._-]{3,32}\z",
        RegexOptions.CultureInvariant);

    public static bool TryValidate(string? username, string? email, out string? error)
    {
        if (username is null || !UsernamePattern.IsMatch(username))
        {
            error = "Username must contain 3–32 letters, numbers, dots, underscores, or hyphens.";
            return false;
        }

        if (email is null || email.Length > 254 ||
            !MailAddress.TryCreate(email, out var parsedEmail) ||
            !string.Equals(parsedEmail.Address, email, StringComparison.OrdinalIgnoreCase))
        {
            error = "Enter a valid email address (maximum 254 characters).";
            return false;
        }

        error = null;
        return true;
    }
}
