using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using SafeVault.Web;

namespace SafeVault.Tests;

[CollectionDefinition("SafeVault web integration", DisableParallelization = true)]
public sealed class SafeVaultWebIntegrationCollection { }

[Collection("SafeVault web integration")]
public class SafeVaultAuthenticationTests
{
    private const string AdminPassword = "GoodAdminPassword123!";
    private const string UserPassword = "CorrectHorseBatteryStaple1!";

    [Fact]
    public async Task Registration_hashes_password_and_login_rejects_invalid_credentials()
    {
        var connectionString = CreateMemoryConnectionString();
        await using var keepDatabaseAlive = new SqliteConnection(connectionString);
        await keepDatabaseAlive.OpenAsync();

        var repository = new SqliteAccountRepository(connectionString);
        await repository.InitializeAsync();
        var service = new SafeVaultAccountService(repository, new BCryptPasswordHasher());

        var registration = await service.RegisterUserAsync(
            "alice",
            "alice@example.com",
            UserPassword);

        Assert.True(registration.Succeeded);
        var storedAccount = await repository.FindByUsernameAsync("alice");
        Assert.NotNull(storedAccount);
        Assert.NotEqual(UserPassword, storedAccount.PasswordHash);
        Assert.StartsWith("$2", storedAccount.PasswordHash);
        Assert.Equal(SafeVaultRoles.User, storedAccount.Role);

        Assert.Null(await service.AuthenticateAsync("alice", "wrong-password"));
        Assert.Null(await service.AuthenticateAsync("unknown-user", UserPassword));

        var authenticatedAccount = await service.AuthenticateAsync("alice", UserPassword);
        Assert.NotNull(authenticatedAccount);
        Assert.Equal("alice", authenticatedAccount.Username);
    }

    [Fact]
    public async Task Login_and_admin_route_enforce_roles_and_ignore_public_role_input()
    {
        var connectionString = CreateMemoryConnectionString();
        await using var keepDatabaseAlive = new SqliteConnection(connectionString);
        await keepDatabaseAlive.OpenAsync();
        using var environment = ConfigureEnvironment(connectionString);
        using var factory = new WebApplicationFactory<Program>();
        var clientOptions = new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false
        };
        using var userClient = factory.CreateClient(clientOptions);

        var activityOnePage = await userClient.GetAsync("/");
        Assert.Equal(HttpStatusCode.OK, activityOnePage.StatusCode);
        Assert.Contains("/register", await activityOnePage.Content.ReadAsStringAsync());

        const string xssPayload = "<script>alert(1)</script>";
        var xssResponse = await userClient.PostAsync(
            "/",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["username"] = xssPayload,
                ["email"] = "alice@example.com"
            }));
        Assert.Equal(HttpStatusCode.BadRequest, xssResponse.StatusCode);
        var xssHtml = await xssResponse.Content.ReadAsStringAsync();
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", xssHtml);
        Assert.DoesNotContain("<script>", xssHtml);

        var activityOneSaveResponse = await userClient.PostAsync(
            "/",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["username"] = "activity_user",
                ["email"] = "activity@example.com"
            }));
        Assert.Equal(HttpStatusCode.Redirect, activityOneSaveResponse.StatusCode);
        var savedActivityOnePage = await userClient.GetStringAsync("/");
        Assert.DoesNotContain("activity_user", savedActivityOnePage);

        var anonymousResponse = await userClient.GetAsync("/admin");
        Assert.Equal(HttpStatusCode.Redirect, anonymousResponse.StatusCode);
        Assert.Contains("/login", anonymousResponse.Headers.Location!.ToString());

        var registrationResponse = await userClient.PostAsync(
            "/register",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["username"] = "alice",
                ["email"] = "alice@example.com",
                ["password"] = UserPassword,
                ["role"] = SafeVaultRoles.Admin
            }));
        Assert.True(
            registrationResponse.StatusCode == HttpStatusCode.Redirect,
            $"{registrationResponse.StatusCode}: {await registrationResponse.Content.ReadAsStringAsync()}");

        var repository = factory.Services.GetRequiredService<SqliteAccountRepository>();
        var account = await repository.FindByUsernameAsync("alice");
        Assert.NotNull(account);
        Assert.Equal(SafeVaultRoles.User, account.Role);

        var invalidLoginResponse = await userClient.PostAsync(
            "/login",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["username"] = "alice",
                ["password"] = "not-the-password"
            }));
        Assert.Equal(HttpStatusCode.Unauthorized, invalidLoginResponse.StatusCode);

        var userLoginResponse = await userClient.PostAsync(
            "/login",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["username"] = "alice",
                ["password"] = UserPassword
            }));
        Assert.Equal(HttpStatusCode.Redirect, userLoginResponse.StatusCode);

        var deniedAdminResponse = await userClient.GetAsync("/admin");
        Assert.Equal(HttpStatusCode.Redirect, deniedAdminResponse.StatusCode);
        Assert.Contains("/access-denied", deniedAdminResponse.Headers.Location!.ToString());

        using var adminClient = factory.CreateClient(clientOptions);
        var adminLoginResponse = await adminClient.PostAsync(
            "/login",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["username"] = "safevault-admin",
                ["password"] = AdminPassword
            }));
        Assert.Equal(HttpStatusCode.Redirect, adminLoginResponse.StatusCode);
        var adminHome = await adminClient.GetStringAsync("/");
        Assert.Contains("Signed in as safevault-admin", adminHome);
        Assert.Contains("activity_user", adminHome);

        var dashboardResponse = await adminClient.GetAsync("/admin");
        Assert.Equal(HttpStatusCode.OK, dashboardResponse.StatusCode);
        var dashboardHtml = await dashboardResponse.Content.ReadAsStringAsync();
        Assert.Contains("Admin Dashboard", dashboardHtml);
        Assert.Contains("alice@example.com", dashboardHtml);
        Assert.DoesNotContain(account.PasswordHash, dashboardHtml);
    }

    private static string CreateMemoryConnectionString() =>
        new SqliteConnectionStringBuilder
        {
            DataSource = $"SafeVaultAuth-{Guid.NewGuid():N}",
            Mode = SqliteOpenMode.Memory,
            Cache = SqliteCacheMode.Shared
        }.ToString();

    private static IDisposable ConfigureEnvironment(string connectionString) =>
        new EnvironmentOverrides(new Dictionary<string, string>
        {
            ["ConnectionStrings__SafeVault"] = connectionString,
            ["BootstrapAdmin__Username"] = "safevault-admin",
            ["BootstrapAdmin__Email"] = "admin@example.com",
            ["BootstrapAdmin__Password"] = AdminPassword
        });

    private sealed class EnvironmentOverrides : IDisposable
    {
        private readonly Dictionary<string, string?> previousValues;

        public EnvironmentOverrides(IReadOnlyDictionary<string, string> values)
        {
            previousValues = values.Keys.ToDictionary(key => key, Environment.GetEnvironmentVariable);
            foreach (var (key, value) in values)
            {
                Environment.SetEnvironmentVariable(key, value);
            }
        }

        public void Dispose()
        {
            foreach (var (key, value) in previousValues)
            {
                Environment.SetEnvironmentVariable(key, value);
            }
        }
    }
}
