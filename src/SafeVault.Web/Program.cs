using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using SafeVault.Web;

var builder = WebApplication.CreateBuilder(args);
var connectionString = builder.Configuration.GetConnectionString("SafeVault")
    ?? "Data Source=safevault.db";
var users = new SqliteUserRepository(connectionString);
var accounts = new SqliteAccountRepository(connectionString);
await users.InitializeAsync();
await accounts.InitializeAsync();

var accountService = new SafeVaultAccountService(accounts, new BCryptPasswordHasher());
var bootstrapUsername = builder.Configuration["BootstrapAdmin:Username"];
var bootstrapEmail = builder.Configuration["BootstrapAdmin:Email"];
var bootstrapPassword = builder.Configuration["BootstrapAdmin:Password"];
var bootstrapValues = new[] { bootstrapUsername, bootstrapEmail, bootstrapPassword };
if (bootstrapValues.Any(value => value is not null))
{
    if (bootstrapValues.Any(string.IsNullOrWhiteSpace))
    {
        throw new InvalidOperationException(
            "BootstrapAdmin:Username, BootstrapAdmin:Email, and BootstrapAdmin:Password must all be configured.");
    }

    if (!await accountService.TryBootstrapAdminAsync(
            bootstrapUsername!,
            bootstrapEmail!,
            bootstrapPassword!))
    {
        throw new InvalidOperationException(
            "The bootstrap administrator could not be created or the username is already assigned to a non-admin account.");
    }
}

builder.Services.AddSingleton(users);
builder.Services.AddSingleton(accounts);
builder.Services.AddSingleton(accountService);
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.Cookie.Name = "SafeVault.Auth";
        options.Cookie.HttpOnly = true;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.LoginPath = "/login";
        options.AccessDeniedPath = "/access-denied";
        options.ExpireTimeSpan = TimeSpan.FromMinutes(30);
        options.SlidingExpiration = true;
    });
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy(
        SafeVaultRoles.AdminOnlyPolicy,
        policy => policy.RequireRole(SafeVaultRoles.Admin));
});

var app = builder.Build();
app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/", async (HttpContext context, SqliteUserRepository repository) =>
{
    var savedUsers = await repository.GetAllAsync();
    var signedInUsername = context.User.Identity?.IsAuthenticated == true
        ? context.User.Identity.Name
        : null;
    var isAdmin = context.User.IsInRole(SafeVaultRoles.Admin);
    return Results.Content(
        SafeVaultPage.Render(
            savedUsers,
            authenticatedUsername: signedInUsername,
            showSavedUsers: isAdmin),
        "text/html; charset=utf-8");
});

app.MapPost("/", async (HttpContext context, SqliteUserRepository repository) =>
{
    var request = context.Request;
    if (!request.HasFormContentType)
    {
        return Results.BadRequest("Expected form data.");
    }

    var form = await request.ReadFormAsync();
    var username = form["username"].ToString();
    var email = form["email"].ToString();

    if (!UserInputValidator.TryValidate(username, email, out var error))
    {
        var savedUsers = await repository.GetAllAsync();
        return Results.Content(
            SafeVaultPage.Render(
                savedUsers,
                error,
                username,
                email,
                showSavedUsers: context.User.IsInRole(SafeVaultRoles.Admin)),
            "text/html; charset=utf-8",
            statusCode: StatusCodes.Status400BadRequest);
    }

    await repository.AddAsync(username, email);
    return Results.Redirect("/");
});

app.MapGet("/register", () =>
    Results.Content(AuthenticationPages.RenderRegistration(), "text/html; charset=utf-8"));

app.MapPost("/register", async (
    HttpRequest request,
    SafeVaultAccountService service) =>
{
    if (!request.HasFormContentType)
    {
        return Results.BadRequest("Expected form data.");
    }

    var form = await request.ReadFormAsync();
    var username = form["username"].ToString();
    var email = form["email"].ToString();
    var password = form["password"].ToString();
    var result = await service.RegisterUserAsync(username, email, password);
    if (!result.Succeeded)
    {
        return Results.Content(
            AuthenticationPages.RenderRegistration(result.Error, username, email),
            "text/html; charset=utf-8",
            statusCode: StatusCodes.Status400BadRequest);
    }

    return Results.Redirect("/login");
});

app.MapGet("/login", () =>
    Results.Content(AuthenticationPages.RenderLogin(), "text/html; charset=utf-8"));

app.MapPost("/login", async (
    HttpContext context,
    SafeVaultAccountService service) =>
{
    if (!context.Request.HasFormContentType)
    {
        return Results.BadRequest("Expected form data.");
    }

    var form = await context.Request.ReadFormAsync();
    var username = form["username"].ToString();
    var password = form["password"].ToString();
    var account = await service.AuthenticateAsync(username, password);
    if (account is null)
    {
        return Results.Content(
            AuthenticationPages.RenderLogin("Invalid username or password.", username),
            "text/html; charset=utf-8",
            statusCode: StatusCodes.Status401Unauthorized);
    }

    var claims = new[]
    {
        new Claim(ClaimTypes.Name, account.Username),
        new Claim(ClaimTypes.Role, account.Role)
    };
    var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
    await context.SignInAsync(
        CookieAuthenticationDefaults.AuthenticationScheme,
        new ClaimsPrincipal(identity));
    return Results.Redirect("/");
});

app.MapPost("/logout", async (HttpContext context) =>
{
    await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    return Results.Redirect("/");
}).RequireAuthorization();

app.MapGet("/admin", async (SqliteAccountRepository repository) =>
{
    var allAccounts = await repository.GetAllAsync();
    return Results.Content(
        AuthenticationPages.RenderAdminDashboard(allAccounts),
        "text/html; charset=utf-8");
}).RequireAuthorization(SafeVaultRoles.AdminOnlyPolicy);

app.MapGet("/access-denied", () =>
    Results.Content(
        "<!doctype html><html lang=\"en\"><body><h1>Access denied</h1></body></html>",
        "text/html; charset=utf-8",
        statusCode: StatusCodes.Status403Forbidden));

app.Run();

public partial class Program { }
