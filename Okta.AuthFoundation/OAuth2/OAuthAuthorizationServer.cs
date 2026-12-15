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

using System.Collections.ObjectModel;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Okta.AuthFoundation.OAuth2
{
    /// <summary>
    /// Authorization server metadata (RFC 8414), fetched from <c>{issuer}/.well-known/oauth-authorization-server</c>.
    /// Immutable; every field of the document, typed or not, is readable by key through <see cref="Payload"/>.
    /// </summary>
    [JsonConverter(typeof(OAuthAuthorizationServerJsonConverter))]
    public sealed class OAuthAuthorizationServer : IDiscoveryConfiguration
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="OAuthAuthorizationServer"/> class from a metadata document.
        /// </summary>
        /// <param name="payload">The metadata document's fields, keyed by name.</param>
        /// <exception cref="ArgumentException">
        /// Thrown when <c>issuer</c>, <c>authorization_endpoint</c> or <c>token_endpoint</c> is missing or is not an
        /// absolute HTTP(S) URL, or when an optional endpoint is present but is not an absolute HTTP(S) URL.
        /// </exception>
        public OAuthAuthorizationServer(IReadOnlyDictionary<string, JsonElement> payload)
        {
            ArgumentNullException.ThrowIfNull(payload);

            Payload = new ReadOnlyDictionary<string, JsonElement>(
                payload.ToDictionary(kv => kv.Key, kv => kv.Value.Clone(), StringComparer.Ordinal));

            Issuer = RequiredUri("issuer");
            AuthorizationEndpoint = RequiredUri("authorization_endpoint");
            TokenEndpoint = RequiredUri("token_endpoint");
            JwksUri = OptionalUri("jwks_uri");
            RevocationEndpoint = OptionalUri("revocation_endpoint");
            IntrospectionEndpoint = OptionalUri("introspection_endpoint");
            UserInfoEndpoint = OptionalUri("userinfo_endpoint");
            DeviceAuthorizationEndpoint = OptionalUri("device_authorization_endpoint");
            ScopesSupported = OptionalStrings("scopes_supported");
            ResponseTypesSupported = OptionalStrings("response_types_supported");
            GrantTypesSupported = OptionalStrings("grant_types_supported");
            TokenEndpointAuthMethodsSupported = OptionalStrings("token_endpoint_auth_methods_supported");
        }

        /// <inheritdoc/>
        public IReadOnlyDictionary<string, JsonElement> Payload { get; }

        /// <inheritdoc/>
        public Uri Issuer { get; }

        /// <summary>
        /// Gets the authorization endpoint URI.
        /// </summary>
        public Uri AuthorizationEndpoint { get; }

        /// <inheritdoc/>
        public Uri TokenEndpoint { get; }

        /// <inheritdoc/>
        public Uri? JwksUri { get; }

        /// <inheritdoc/>
        public Uri? RevocationEndpoint { get; }

        /// <inheritdoc/>
        public Uri? IntrospectionEndpoint { get; }

        /// <inheritdoc/>
        public Uri? UserInfoEndpoint { get; }

        /// <inheritdoc/>
        public Uri? DeviceAuthorizationEndpoint { get; }

        /// <inheritdoc/>
        public IReadOnlyList<string>? ScopesSupported { get; }

        /// <inheritdoc/>
        public IReadOnlyList<string>? ResponseTypesSupported { get; }

        /// <inheritdoc/>
        public IReadOnlyList<string>? GrantTypesSupported { get; }

        /// <inheritdoc/>
        public IReadOnlyList<string>? TokenEndpointAuthMethodsSupported { get; }

        private Uri RequiredUri(string key) =>
            OptionalUri(key) ?? throw new ArgumentException(
                $"The authorization server metadata is missing the required '{key}'.");

        private Uri? OptionalUri(string key)
        {
            if (!Payload.TryGetValue(key, out JsonElement value) || value.ValueKind == JsonValueKind.Null)
            {
                return null;
            }

            // On Unix a rooted path such as "/v1/token" parses as an absolute file: URI, so check the scheme too.
            if (value.ValueKind != JsonValueKind.String
                || !Uri.TryCreate(value.GetString(), UriKind.Absolute, out Uri? uri)
                || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
            {
                throw new ArgumentException(
                    $"The authorization server metadata's '{key}' is not an absolute HTTP(S) URL.");
            }

            return uri;
        }

        private ReadOnlyCollection<string>? OptionalStrings(string key)
        {
            if (!Payload.TryGetValue(key, out JsonElement value) || value.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            return value.EnumerateArray()
                .Where(item => item.ValueKind == JsonValueKind.String)
                .Select(item => item.GetString()!)
                .ToList()
                .AsReadOnly();
        }
    }

    /// <summary>
    /// Reads an <see cref="OAuthAuthorizationServer"/> from its JSON document and writes it back unchanged.
    /// </summary>
    internal sealed class OAuthAuthorizationServerJsonConverter : JsonConverter<OAuthAuthorizationServer>
    {
        /// <inheritdoc/>
        public override OAuthAuthorizationServer? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            var payload = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(ref reader, options)
                ?? throw new JsonException("The authorization server metadata is not a JSON object.");

            try
            {
                return new OAuthAuthorizationServer(payload);
            }
            catch (ArgumentException ex)
            {
                throw new JsonException(ex.Message, ex);
            }
        }

        /// <inheritdoc/>
        public override void Write(Utf8JsonWriter writer, OAuthAuthorizationServer value, JsonSerializerOptions options)
        {
            JsonSerializer.Serialize(writer, value.Payload, options);
        }
    }
}
