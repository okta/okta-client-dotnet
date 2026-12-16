// Copyright 2026 Okta, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

using Okta.AuthFoundation.TokenManagement;

namespace Okta.OAuth2
{
    /// <summary>
    /// An RFC 8693 token type, as used for <c>subject_token_type</c>, <c>actor_token_type</c> and
    /// <c>requested_token_type</c>. Known types have named instances; any other type can be given either as a short
    /// name, which is sent as <c>urn:ietf:params:oauth:token-type:{name}</c>, or as a full URN, which is sent unchanged.
    /// </summary>
    public readonly struct TokenExchangeTokenType : IEquatable<TokenExchangeTokenType>
    {
        private const string IetfPrefix = "urn:ietf:params:oauth:token-type:";

        private readonly string? _value;

        /// <summary>
        /// Initializes a new instance of the <see cref="TokenExchangeTokenType"/> struct.
        /// </summary>
        /// <param name="value">A short token type name such as <c>id_token</c>, or a full URN.</param>
        /// <exception cref="ArgumentException">Thrown when <paramref name="value"/> is null or whitespace.</exception>
        public TokenExchangeTokenType(string value)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(value);
            _value = value;
        }

        /// <summary>
        /// Gets the ID token type, <c>urn:ietf:params:oauth:token-type:id_token</c>.
        /// </summary>
        public static TokenExchangeTokenType IdToken { get; } = new("id_token");

        /// <summary>
        /// Gets the access token type, <c>urn:ietf:params:oauth:token-type:access_token</c>.
        /// </summary>
        public static TokenExchangeTokenType AccessToken { get; } = new("access_token");

        /// <summary>
        /// Gets the refresh token type, <c>urn:ietf:params:oauth:token-type:refresh_token</c>.
        /// </summary>
        public static TokenExchangeTokenType RefreshToken { get; } = new("refresh_token");

        /// <summary>
        /// Gets Okta's device secret type, <c>urn:x-oath:params:oauth:token-type:device-secret</c>, used by Native SSO.
        /// </summary>
        public static TokenExchangeTokenType DeviceSecret { get; } = new("urn:x-oath:params:oauth:token-type:device-secret");

        /// <summary>
        /// Gets the Identity Assertion JWT (ID-JAG) type, <c>urn:ietf:params:oauth:token-type:id-jag</c>, requested for
        /// Cross-App Access.
        /// </summary>
        public static TokenExchangeTokenType IdJag { get; } = new("urn:ietf:params:oauth:token-type:id-jag");

        /// <summary>
        /// Gets the value the type was created with: a short name or a full URN.
        /// </summary>
        public string Value => _value ?? string.Empty;

        /// <summary>
        /// Gets the URN sent on the wire. A value that already starts with <c>urn:</c> is returned unchanged.
        /// </summary>
        public string Urn => Value.StartsWith("urn:", StringComparison.OrdinalIgnoreCase) ? Value : IetfPrefix + Value;

        /// <summary>
        /// Converts a short token type name or a full URN to a <see cref="TokenExchangeTokenType"/>.
        /// </summary>
        /// <param name="value">The short name or URN.</param>
        public static implicit operator TokenExchangeTokenType(string value) => new(value);

        /// <summary>
        /// Determines whether two token types send the same URN.
        /// </summary>
        /// <param name="left">The first token type.</param>
        /// <param name="right">The second token type.</param>
        /// <returns><c>true</c> if both send the same URN; otherwise, <c>false</c>.</returns>
        public static bool operator ==(TokenExchangeTokenType left, TokenExchangeTokenType right) => left.Equals(right);

        /// <summary>
        /// Determines whether two token types send different URNs.
        /// </summary>
        /// <param name="left">The first token type.</param>
        /// <param name="right">The second token type.</param>
        /// <returns><c>true</c> if they send different URNs; otherwise, <c>false</c>.</returns>
        public static bool operator !=(TokenExchangeTokenType left, TokenExchangeTokenType right) => !left.Equals(right);

        /// <summary>
        /// Maps a stored <see cref="TokenKind"/> to its token exchange type.
        /// </summary>
        /// <param name="kind">The token kind.</param>
        /// <returns>The matching token exchange type.</returns>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when <paramref name="kind"/> is not recognized.</exception>
        public static TokenExchangeTokenType FromTokenKind(TokenKind kind) => kind switch
        {
            TokenKind.AccessToken => AccessToken,
            TokenKind.RefreshToken => RefreshToken,
            TokenKind.IdToken => IdToken,
            TokenKind.DeviceSecret => DeviceSecret,
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };

        /// <inheritdoc/>
        public bool Equals(TokenExchangeTokenType other) => string.Equals(Urn, other.Urn, StringComparison.Ordinal);

        /// <inheritdoc/>
        public override bool Equals(object? obj) => obj is TokenExchangeTokenType other && Equals(other);

        /// <inheritdoc/>
        public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Urn);

        /// <inheritdoc/>
        public override string ToString() => Urn;
    }
}
