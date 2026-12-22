namespace PqcReady.Core;

/// <summary>How code reaches the member a <see cref="UserApi"/> names.</summary>
public enum UserApiMember
{
    Method,
    Property,
    Constructor,
}

/// <summary>
/// One entry of a user catalog: a member of the user's own library and the algorithm it uses. <paramref name="KeyBits"/> and
/// <paramref name="KeyBytes"/> are parameter names; <paramref name="DefaultKeyBits"/> applies to an overload without the parameter.
/// </summary>
public sealed record UserApi(
    string Type,
    UserApiMember Kind,
    string? Member,
    string Algorithm,
    string? KeyBits = null,
    string? KeyBytes = null,
    int? DefaultKeyBits = null,
    int? HashBits = null);

/// <summary>An entry with the 1-based line it stands on, for messages about it.</summary>
public sealed record UserApiEntry(UserApi Api, int Line);

/// <summary>Why a part of the file was not used, at a 1-based line.</summary>
public sealed record UserCatalogError(int Line, string Message);
