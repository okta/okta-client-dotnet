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

using System.Text.Json;
using System.Text.Json.Serialization;

namespace Okta.AuthFoundation.TokenManagement
{
    /// <summary>
    /// The <c>token_type</c> an authorization server issued a token with. Known values have named
    /// instances; any other value is preserved as its raw string.
    /// </summary>
    /// <remarks>
    /// Token types compare case-insensitively (RFC 6749 §5.1), but <see cref="Value"/> keeps the
    /// string exactly as the server sent it.
    /// </remarks>
    [JsonConverter(typeof(GrantedTokenTypeJsonConverter))]
    public readonly struct GrantedTokenType : IEquatable<GrantedTokenType>
    {
        private readonly string? _value;

        /// <summary>
        /// Initializes a new instance of the <see cref="GrantedTokenType"/> struct.
        /// </summary>
        /// <param name="value">The raw <c>token_type</c> value.</param>
        /// <exception cref="ArgumentException">Thrown when <paramref name="value"/> is null or whitespace.</exception>
        public GrantedTokenType(string value)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(value);
            _value = value;
        }

        /// <summary>
        /// Gets the <c>Bearer</c> token type (RFC 6750).
        /// </summary>
        public static GrantedTokenType Bearer { get; } = new("Bearer");

        /// <summary>
        /// Gets the <c>DPoP</c> token type (RFC 9449).
        /// </summary>
        public static GrantedTokenType DPoP { get; } = new("DPoP");

        /// <summary>
        /// Gets the <c>N_A</c> token type (RFC 8693 §2.2.1), used when the issued token is not an access
        /// token, such as an Identity Assertion JWT (ID-JAG).
        /// </summary>
        public static GrantedTokenType NotApplicable { get; } = new("N_A");

        /// <summary>
        /// Gets the raw <c>token_type</c> value.
        /// </summary>
        public string Value => _value ?? string.Empty;

        /// <summary>
        /// Gets a value indicating whether this is one of the token types the SDK names.
        /// </summary>
        public bool IsKnown => this == Bearer || this == DPoP || this == NotApplicable;

        /// <summary>
        /// Converts a raw <c>token_type</c> value to a <see cref="GrantedTokenType"/>.
        /// </summary>
        /// <param name="value">The raw value.</param>
        public static implicit operator GrantedTokenType(string value) => new(value);

        /// <summary>
        /// Determines whether two token types are equal, ignoring case.
        /// </summary>
        /// <param name="left">The first token type.</param>
        /// <param name="right">The second token type.</param>
        /// <returns><c>true</c> if the token types are equal; otherwise, <c>false</c>.</returns>
        public static bool operator ==(GrantedTokenType left, GrantedTokenType right) => left.Equals(right);

        /// <summary>
        /// Determines whether two token types differ, ignoring case.
        /// </summary>
        /// <param name="left">The first token type.</param>
        /// <param name="right">The second token type.</param>
        /// <returns><c>true</c> if the token types differ; otherwise, <c>false</c>.</returns>
        public static bool operator !=(GrantedTokenType left, GrantedTokenType right) => !left.Equals(right);

        /// <inheritdoc/>
        public bool Equals(GrantedTokenType other) => string.Equals(Value, other.Value, StringComparison.OrdinalIgnoreCase);

        /// <inheritdoc/>
        public override bool Equals(object? obj) => obj is GrantedTokenType other && Equals(other);

        /// <inheritdoc/>
        public override int GetHashCode() => StringComparer.OrdinalIgnoreCase.GetHashCode(Value);

        /// <inheritdoc/>
        public override string ToString() => Value;
    }

    /// <summary>
    /// Serializes a <see cref="GrantedTokenType"/> as its raw string.
    /// </summary>
    internal sealed class GrantedTokenTypeJsonConverter : JsonConverter<GrantedTokenType>
    {
        /// <inheritdoc/>
        public override GrantedTokenType Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            var value = reader.TokenType == JsonTokenType.String ? reader.GetString() : null;
            if (string.IsNullOrWhiteSpace(value))
            {
                throw new JsonException("token_type must be a non-empty string.");
            }

            return new GrantedTokenType(value);
        }

        /// <inheritdoc/>
        public override void Write(Utf8JsonWriter writer, GrantedTokenType value, JsonSerializerOptions options)
        {
            writer.WriteStringValue(value.Value);
        }
    }
}
