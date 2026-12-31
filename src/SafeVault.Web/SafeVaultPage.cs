using System.Text;
using System.Text.Encodings.Web;

namespace SafeVault.Web;

public static class SafeVaultPage
{
    public static string Render(
        IEnumerable<SafeVaultUser> users,
        string? error = null,
        string? username = null,
        string? email = null,
        string? authenticatedUsername = null,
        bool showSavedUsers = true)
    {
        var html = new StringBuilder("""
            <!doctype html>
            <html lang="en">
            <head>
              <meta charset="utf-8">
              <meta name="viewport" content="width=device-width, initial-scale=1">
              <title>SafeVault Activity 1</title>
            </head>
            <body>
              <main>
                <h1>SafeVault Activity 1</h1>
            """);
        if (authenticatedUsername is null)
        {
            html.Append("""
                <nav><a href="/register">Register</a> | <a href="/login">Sign in</a></nav>
            """);
        }
        else
        {
            html.Append("<p>Signed in as ")
                .Append(HtmlEncoder.Default.Encode(authenticatedUsername))
                .Append("""
                    .</p><form method="post" action="/logout"><button type="submit">Sign out</button></form>
                """);
        }

        html.Append("""
                <form method="post">
                  <label>Username <input name="username" maxlength="32" value="
            """);
        html.Append(HtmlEncoder.Default.Encode(username ?? string.Empty));
        html.Append("""
            " required></label>
                  <label>Email <input name="email" type="email" maxlength="254" value="
            """);
        html.Append(HtmlEncoder.Default.Encode(email ?? string.Empty));
        html.Append("""
            " required></label>
                  <button type="submit">Save</button>
                </form>
            """);

        if (error is not null)
        {
            html.Append("<p role=\"alert\">")
                .Append(HtmlEncoder.Default.Encode(error))
                .Append("</p>");
        }

        if (showSavedUsers)
        {
            html.Append("""
                    <h2>Saved users</h2>
                    <ul>
                """);
            foreach (var user in users)
            {
                html.Append("<li>")
                    .Append(HtmlEncoder.Default.Encode(user.Username))
                    .Append(" — ")
                    .Append(HtmlEncoder.Default.Encode(user.Email))
                    .Append("</li>");
            }

            html.Append("""
                    </ul>
                """);
        }

        html.Append("""
              </main>
            </body>
            </html>
            """);
        return html.ToString();
    }
}
