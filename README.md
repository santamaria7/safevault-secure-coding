# SafeVault Activity 1

A small ASP.NET Core form demonstrating three separate controls:

- **Input validation:** usernames must be 3–32 Unicode letters/numbers or `.`, `_`, `-`; email addresses must be valid and at most 254 characters. Accepted values are stored unchanged.
- **SQL injection prevention:** the SQLite repository binds submitted values as SQL parameters. Validation is not the SQL injection defense.
- **XSS prevention:** every user-controlled value is HTML-encoded where it is rendered. Validation does not replace context-aware output encoding.

This is a secure-coding exercise, not a production account system.

## Requirements

- .NET 10 SDK

## Run

If a local .NET development certificate is not installed, create and trust one:

```sh
dotnet dev-certs https --trust
```

Then run from the repository root:

```sh
dotnet run --project src/SafeVault.Web --launch-profile https
```

Trusting the local .NET development certificate is usually needed only once per machine. Open the HTTPS URL printed by ASP.NET Core, then submit a username and email. The default SQLite database is created as `safevault.db` in the process working directory.

## Activity 2: accounts and roles

Open `/register` to create an account, then `/login` to sign in. Registration always assigns the `user` role; a submitted role field is ignored. Passwords are hashed with BCrypt.Net-Next and are never stored in plaintext. Passwords must be 12–72 UTF-8 bytes to satisfy the minimum length and BCrypt's input limit.

The `/admin` dashboard requires the `admin` role. To create its first administrator, supply these configuration values through a secret store or environment variables before starting the app:

- `BootstrapAdmin__Username`
- `BootstrapAdmin__Email`
- `BootstrapAdmin__Password`

All three values are required together. The password is hashed before storage. If the configured username already belongs to a non-admin account, startup fails rather than escalating that account. Without bootstrap configuration, newly registered accounts remain regular users and cannot access `/admin`.

Authentication uses a 30-minute, HTTP-only, secure, SameSite=Strict cookie. Use the HTTPS URL printed by the app; the authentication cookie is not sent over plain HTTP.

The Activity 1 form remains public, but its saved-user listing is visible only to administrators.

## Tests

```sh
dotnet test
```

The SQLite tests use real in-memory databases. SQL injection tests submit a `DROP TABLE` payload to an insert and an `OR 1=1` payload to account lookup, independently of form validation. XSS tests check output encoding on the Activity 1, login, registration, and admin pages. Authentication tests verify BCrypt storage and login, reject invalid credentials, ensure public registration cannot assign the admin role, and exercise allowed and denied access to the admin route.
