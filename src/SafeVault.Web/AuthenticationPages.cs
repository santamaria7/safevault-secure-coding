using System.Text;
using System.Text.Encodings.Web;

namespace SafeVault.Web;

public static class AuthenticationPages
{
    public static string RenderLogin(string? error = null, string? username = null)
    {
        var html = new StringBuilder("""
            <!doctype html>
            <html lang="en">
            <head><meta charset="utf-8"><title>Sign in | SafeVault</title></head>
            <body><main>
              <h1>Sign in</h1>
              <form method="post" action="/login">
                <label>Username <input name="username" autocomplete="username" value="
            """);
        html.Append(HtmlEncoder.Default.Encode(username ?? string.Empty));
        html.Append("""
            " required></label>
                <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
                <button type="submit">Sign in</button>
              </form>
            """);
        AppendError(html, error);
        html.Append("""
              <p><a href="/register">Create an account</a></p>
            </main></body></html>
            """);
        return html.ToString();
    }

    public static string RenderRegistration(
        string? error = null,
        string? username = null,
        string? email = null)
    {
        var html = new StringBuilder("""
            <!doctype html>
            <html lang="en">
            <head><meta charset="utf-8"><title>Create account | SafeVault</title></head>
            <body><main>
              <h1>Create account</h1>
              <form method="post" action="/register">
                <label>Username <input name="username" autocomplete="username" maxlength="32" value="
            """);
        html.Append(HtmlEncoder.Default.Encode(username ?? string.Empty));
        html.Append("""
            " required></label>
                <label>Email <input name="email" type="email" autocomplete="email" maxlength="254" value="
            """);
        html.Append(HtmlEncoder.Default.Encode(email ?? string.Empty));
        html.Append("""
            " required></label>
                <label>Password <input name="password" type="password" autocomplete="new-password" required></label>
                <button type="submit">Register</button>
              </form>
            """);
        AppendError(html, error);
        html.Append("""
              <p><a href="/login">Sign in</a></p>
            </main></body></html>
            """);
        return html.ToString();
    }

    public static string RenderAdminDashboard(IEnumerable<SafeVaultAccount> accounts)
    {
        var html = new StringBuilder("""
            <!doctype html>
            <html lang="en">
            <head><meta charset="utf-8"><title>Admin Dashboard | SafeVault</title></head>
            <body><main>
              <h1>Admin Dashboard</h1>
              <table>
                <thead><tr><th>Username</th><th>Email</th><th>Role</th></tr></thead>
                <tbody>
            """);

        foreach (var account in accounts)
        {
            html.Append("<tr><td>")
                .Append(HtmlEncoder.Default.Encode(account.Username))
                .Append("</td><td>")
                .Append(HtmlEncoder.Default.Encode(account.Email))
                .Append("</td><td>")
                .Append(HtmlEncoder.Default.Encode(account.Role))
                .Append("</td></tr>");
        }

        html.Append("""
                </tbody>
              </table>
              <form method="post" action="/logout"><button type="submit">Sign out</button></form>
            </main></body></html>
            """);
        return html.ToString();
    }

    private static void AppendError(StringBuilder html, string? error)
    {
        if (error is not null)
        {
            html.Append("<p role=\"alert\">")
                .Append(HtmlEncoder.Default.Encode(error))
                .Append("</p>");
        }
    }
}
