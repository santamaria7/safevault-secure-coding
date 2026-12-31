using Microsoft.Data.Sqlite;
using SafeVault.Web;

namespace SafeVault.Tests;

public class SafeVaultSecurityTests
{
    [Fact]
    public void Validator_accepts_valid_unicode_username_and_email()
    {
        const string username = "Jöhn_42";
        const string email = "john@example.com";

        var isValid = UserInputValidator.TryValidate(username, email, out var error);

        Assert.True(isValid);
        Assert.Null(error);
    }

    [Theory]
    [InlineData("<script>alert(1)</script>", "alice@example.com")]
    [InlineData("alice'); DROP TABLE users; --", "alice@example.com")]
    [InlineData("alice", "not-an-email")]
    public void Validator_rejects_malformed_or_markup_input(string username, string email)
    {
        Assert.False(UserInputValidator.TryValidate(username, email, out var error));
        Assert.NotNull(error);
    }

    [Fact]
    public async Task Sql_injection_payload_is_stored_as_data_in_sqlite()
    {
        var connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = $"SafeVault-{Guid.NewGuid():N}",
            Mode = SqliteOpenMode.Memory,
            Cache = SqliteCacheMode.Shared
        }.ToString();
        await using var keepDatabaseAlive = new SqliteConnection(connectionString);
        await keepDatabaseAlive.OpenAsync();

        var repository = new SqliteUserRepository(connectionString);
        await repository.InitializeAsync();

        const string injection = "attacker'); DROP TABLE users; --";
        await repository.AddAsync(injection, "attacker@example.com");
        await repository.AddAsync("Jöhn_42", "john@example.com");

        var users = await repository.GetAllAsync();
        Assert.Collection(
            users,
            user =>
            {
                Assert.Equal(injection, user.Username);
                Assert.Equal("attacker@example.com", user.Email);
            },
            user =>
            {
                Assert.Equal("Jöhn_42", user.Username);
                Assert.Equal("john@example.com", user.Email);
            });
    }

    [Fact]
    public async Task Sql_injection_payload_does_not_change_account_lookup_query()
    {
        var connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = $"SafeVaultLookup-{Guid.NewGuid():N}",
            Mode = SqliteOpenMode.Memory,
            Cache = SqliteCacheMode.Shared
        }.ToString();
        await using var keepDatabaseAlive = new SqliteConnection(connectionString);
        await keepDatabaseAlive.OpenAsync();

        var repository = new SqliteAccountRepository(connectionString);
        await repository.InitializeAsync();
        await repository.TryCreateAsync(
            "alice",
            "alice@example.com",
            "test-password-hash",
            SafeVaultRoles.User);

        var result = await repository.FindByUsernameAsync("alice' OR 1=1 --");

        Assert.Null(result);
    }

    [Fact]
    public void Html_renderer_encodes_user_values_in_text_and_attribute_contexts()
    {
        const string payload = "\"><script>alert(1)</script>";
        var user = new SafeVaultUser(1, payload, "attacker@example.com");

        var html = SafeVaultPage.Render([user], payload, payload, payload);

        Assert.Contains("&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;", html);
        Assert.DoesNotContain("<script>", html);
    }

    [Fact]
    public void Authentication_pages_encode_attacker_controlled_values()
    {
        const string payload = "\"><script>alert(1)</script>";
        var encodedPayload = "&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;";

        var loginHtml = AuthenticationPages.RenderLogin(payload, payload);
        var registrationHtml = AuthenticationPages.RenderRegistration(payload, payload, payload);
        var dashboardHtml = AuthenticationPages.RenderAdminDashboard(
            [new SafeVaultAccount(1, payload, payload, "not-rendered", SafeVaultRoles.User)]);

        Assert.Contains(encodedPayload, loginHtml);
        Assert.Contains(encodedPayload, registrationHtml);
        Assert.Contains(encodedPayload, dashboardHtml);
        Assert.DoesNotContain("<script>", loginHtml);
        Assert.DoesNotContain("<script>", registrationHtml);
        Assert.DoesNotContain("<script>", dashboardHtml);
        Assert.DoesNotContain("not-rendered", dashboardHtml);
    }
}
