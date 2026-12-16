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

using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Okta.AuthFoundation.Claims;
using Okta.AuthFoundation.Exceptions;
using Okta.AuthFoundation.OAuth2;
using Xunit;

namespace Okta.Client.Sdk.Tests
{
    public class AuthorizationServerMetadataTests : IDisposable
    {
        private const string Issuer = "https://example.okta.com/oauth2/aus123";
        private const string MetadataPath = "/oauth2/aus123/.well-known/oauth-authorization-server";
        private const string OpenIdPath = "/oauth2/aus123/.well-known/openid-configuration";

        private readonly Dictionary<string, string> _responses = new();
        private readonly List<string> _requestedPaths = new();
        private readonly TestHttpMessageHandler _handler;
        private readonly HttpClient _httpClient;
        private readonly OAuth2Client _client;

        public AuthorizationServerMetadataTests()
        {
            _handler = new TestHttpMessageHandler((request, cancellationToken) =>
            {
                string path = request.RequestUri!.AbsolutePath;
                lock (_requestedPaths)
                {
                    _requestedPaths.Add(path);
                }

                return Task.FromResult(_responses.TryGetValue(path, out string? body)
                    ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) }
                    : new HttpResponseMessage(HttpStatusCode.NotFound) { Content = new StringContent("Not Found") });
            });
            _httpClient = new HttpClient(_handler);
            _client = new OAuth2Client(new OAuth2ClientConfiguration(new Uri(Issuer), "client-id"), _httpClient);
        }

        public void Dispose()
        {
            _client.Dispose();
            _httpClient.Dispose();
            _handler.Dispose();
            GC.SuppressFinalize(this);
        }

        [Fact]
        public void Model_ParsesDocumentWithRequiredFields()
        {
            var metadata = Parse(MetadataJson());

            Assert.Equal(new Uri(Issuer), metadata.Issuer);
            Assert.Equal(new Uri($"{Issuer}/v1/authorize"), metadata.AuthorizationEndpoint);
            Assert.Equal(new Uri($"{Issuer}/v1/token"), metadata.TokenEndpoint);
        }

        [Theory]
        [InlineData("issuer")]
        [InlineData("authorization_endpoint")]
        [InlineData("token_endpoint")]
        public void Model_RejectsDocumentMissingRequiredField(string field)
        {
            var json = MetadataJson(omit: field);

            var ex = Assert.Throws<JsonException>(() => Parse(json));
            Assert.Contains(field, ex.Message);
        }

        [Fact]
        public void Model_RejectsRelativeEndpoint()
        {
            var json = MetadataJson(extra: @"""revocation_endpoint"": ""/v1/revoke""");

            var ex = Assert.Throws<JsonException>(() => Parse(json));
            Assert.Contains("revocation_endpoint", ex.Message);
        }

        [Fact]
        public void Model_JwksUriIsOptional()
        {
            var metadata = Parse(MetadataJson());

            Assert.Null(metadata.JwksUri);
        }

        [Fact]
        public void Model_TypedAccessorsReturnValuesWhenPresent()
        {
            var metadata = Parse(MetadataJson(extra: $@"
                ""jwks_uri"": ""{Issuer}/v1/keys"",
                ""revocation_endpoint"": ""{Issuer}/v1/revoke"",
                ""introspection_endpoint"": ""{Issuer}/v1/introspect"",
                ""userinfo_endpoint"": ""{Issuer}/v1/userinfo"",
                ""device_authorization_endpoint"": ""{Issuer}/v1/device/authorize"",
                ""scopes_supported"": [""openid"", ""chat.read""],
                ""response_types_supported"": [""code""],
                ""grant_types_supported"": [""authorization_code"", ""urn:ietf:params:oauth:grant-type:jwt-bearer""],
                ""token_endpoint_auth_methods_supported"": [""private_key_jwt""]"));

            Assert.Equal(new Uri($"{Issuer}/v1/keys"), metadata.JwksUri);
            Assert.Equal(new Uri($"{Issuer}/v1/revoke"), metadata.RevocationEndpoint);
            Assert.Equal(new Uri($"{Issuer}/v1/introspect"), metadata.IntrospectionEndpoint);
            Assert.Equal(new Uri($"{Issuer}/v1/userinfo"), metadata.UserInfoEndpoint);
            Assert.Equal(new Uri($"{Issuer}/v1/device/authorize"), metadata.DeviceAuthorizationEndpoint);
            Assert.Equal(new List<string> { "openid", "chat.read" }, metadata.ScopesSupported);
            Assert.Equal(new List<string> { "code" }, metadata.ResponseTypesSupported);
            Assert.Contains("urn:ietf:params:oauth:grant-type:jwt-bearer", metadata.GrantTypesSupported!);
            Assert.Equal(new List<string> { "private_key_jwt" }, metadata.TokenEndpointAuthMethodsSupported);
        }

        [Fact]
        public void Model_TypedAccessorsReturnNullWhenAbsent()
        {
            var metadata = Parse(MetadataJson());

            Assert.Null(metadata.RevocationEndpoint);
            Assert.Null(metadata.IntrospectionEndpoint);
            Assert.Null(metadata.UserInfoEndpoint);
            Assert.Null(metadata.DeviceAuthorizationEndpoint);
            Assert.Null(metadata.ScopesSupported);
            Assert.Null(metadata.ResponseTypesSupported);
            Assert.Null(metadata.GrantTypesSupported);
            Assert.Null(metadata.TokenEndpointAuthMethodsSupported);
        }

        [Fact]
        public void Model_UnknownFieldIsReadableByKey()
        {
            IHasClaims metadata = Parse(MetadataJson(extra: @"""okta_custom_field"": ""custom-value"""));

            Assert.Equal("custom-value", metadata.GetValue<string>("okta_custom_field"));
        }

        [Fact]
        public void Model_AndOpenIdConfiguration_ArePolymorphic()
        {
            var openId = JsonSerializer.Deserialize<OpenIdConfiguration>(OpenIdJson(extra: @"""okta_custom_field"": ""oidc-value"""))!;
            var documents = new IDiscoveryConfiguration[] { Parse(MetadataJson(extra: @"""okta_custom_field"": ""as-value""")), openId };

            Assert.All(documents, document => Assert.Equal(new Uri($"{Issuer}/v1/token"), document.TokenEndpoint));
            Assert.Equal("as-value", documents[0].GetValue<string>("okta_custom_field"));
            Assert.Equal("oidc-value", documents[1].GetValue<string>("okta_custom_field"));
            Assert.Contains("authorization_code", openId.GrantTypesSupported!);
        }

        [Fact]
        public void Model_SerializesBackToTheOriginalFields()
        {
            var metadata = Parse(MetadataJson(extra: @"""okta_custom_field"": ""custom-value"""));

            var roundTripped = Parse(JsonSerializer.Serialize(metadata));

            Assert.Equal(metadata.TokenEndpoint, roundTripped.TokenEndpoint);
            Assert.Equal("custom-value", ((IHasClaims)roundTripped).GetValue<string>("okta_custom_field"));
        }

        [Theory]
        [InlineData("https://example.okta.com/oauth2/aus123", "https://example.okta.com/oauth2/aus123/.well-known/oauth-authorization-server")]
        [InlineData("https://example.okta.com/oauth2/aus123/", "https://example.okta.com/oauth2/aus123/.well-known/oauth-authorization-server")]
        [InlineData("https://example.okta.com", "https://example.okta.com/.well-known/oauth-authorization-server")]
        public void Configuration_DerivesMetadataUrlFromIssuer(string issuer, string expected)
        {
            var configuration = new OAuth2ClientConfiguration(new Uri(issuer), "client-id");

            Assert.Equal(new Uri(expected), configuration.AuthorizationServerMetadataUrl);
        }

        [Fact]
        public async Task Fetch_GetsTheWellKnownUrl_AndReturnsTheDocument()
        {
            _responses[MetadataPath] = MetadataJson();

            var metadata = await _client.FetchOAuthServerMetadataAsync();

            Assert.Equal(new Uri($"{Issuer}/v1/token"), metadata.TokenEndpoint);
            Assert.Equal(new[] { MetadataPath }, _requestedPaths);
        }

        [Fact]
        public async Task Fetch_ThrowsWhenIssuerDoesNotMatch()
        {
            _responses[MetadataPath] = MetadataJson(issuer: "https://example.okta.com/oauth2/other");

            var ex = await Assert.ThrowsAsync<OAuth2Exception>(() => _client.FetchOAuthServerMetadataAsync());

            Assert.Contains("authorization server metadata", ex.Message);
            Assert.Contains("does not match the configured issuer", ex.Message);
        }

        [Fact]
        public async Task Fetch_ThrowsOnHttpFailure()
        {
            var ex = await Assert.ThrowsAsync<OAuth2Exception>(() => _client.FetchOAuthServerMetadataAsync());

            Assert.Contains("Failed to retrieve authorization server metadata", ex.Message);
        }

        [Fact]
        public async Task Fetch_CachesTheDocument()
        {
            _responses[MetadataPath] = MetadataJson();

            await _client.FetchOAuthServerMetadataAsync();
            await _client.FetchOAuthServerMetadataAsync();

            Assert.Single(_requestedPaths);
        }

        [Fact]
        public async Task Caches_AreIndependent()
        {
            _responses[MetadataPath] = MetadataJson();
            _responses[OpenIdPath] = OpenIdJson();

            await _client.FetchOpenIdConfigurationAsync();
            await _client.FetchOAuthServerMetadataAsync();
            await _client.FetchOpenIdConfigurationAsync();
            await _client.FetchOAuthServerMetadataAsync();

            Assert.Equal(new[] { OpenIdPath, MetadataPath }, _requestedPaths);
        }

        [Fact]
        public void CurrentDiscoveryConfiguration_IsNullBeforeAnyFetch()
        {
            Assert.Null(_client.CurrentDiscoveryConfiguration());
        }

        [Fact]
        public async Task CurrentDiscoveryConfiguration_ReturnsAuthorizationServerMetadata_WhenOnlyItIsCached()
        {
            _responses[MetadataPath] = MetadataJson();

            await _client.FetchOAuthServerMetadataAsync();

            Assert.IsType<OAuthAuthorizationServer>(_client.CurrentDiscoveryConfiguration());
        }

        [Fact]
        public async Task CurrentDiscoveryConfiguration_PrefersOpenIdConfiguration_WhenBothAreCached()
        {
            _responses[MetadataPath] = MetadataJson();
            _responses[OpenIdPath] = OpenIdJson();

            await _client.FetchOAuthServerMetadataAsync();
            await _client.FetchOpenIdConfigurationAsync();

            Assert.IsType<OpenIdConfiguration>(_client.CurrentDiscoveryConfiguration());
        }

        [Fact]
        public async Task Jwks_UsesAuthorizationServerMetadataJwksUri_WhenItHasOne()
        {
            _responses[MetadataPath] = MetadataJson(extra: $@"""jwks_uri"": ""{Issuer}/v1/as-keys""");
            _responses["/oauth2/aus123/v1/as-keys"] = JwksJson();

            await _client.FetchOAuthServerMetadataAsync();
            JsonWebKeySet jwks = await _client.JwksAsync();

            Assert.NotEmpty(jwks.Keys);
            Assert.DoesNotContain(OpenIdPath, _requestedPaths);
        }

        [Fact]
        public async Task Jwks_FallsBackToOpenIdConfiguration_WhenAuthorizationServerMetadataHasNoJwksUri()
        {
            _responses[MetadataPath] = MetadataJson();
            _responses[OpenIdPath] = OpenIdJson();
            _responses["/oauth2/aus123/v1/keys"] = JwksJson();

            await _client.FetchOAuthServerMetadataAsync();
            JsonWebKeySet jwks = await _client.JwksAsync();

            Assert.NotEmpty(jwks.Keys);
            Assert.Equal(new[] { MetadataPath, OpenIdPath, "/oauth2/aus123/v1/keys" }, _requestedPaths);
        }

        [Fact]
        public async Task Jwks_Throws_WhenNoJwksUriIsAvailable()
        {
            _responses[MetadataPath] = MetadataJson();

            await _client.FetchOAuthServerMetadataAsync();

            await Assert.ThrowsAsync<OAuth2Exception>(() => _client.JwksAsync());
        }

        private static OAuthAuthorizationServer Parse(string json) =>
            JsonSerializer.Deserialize<OAuthAuthorizationServer>(json)!;

        private static string MetadataJson(string issuer = Issuer, string? omit = null, string? extra = null)
        {
            var fields = new Dictionary<string, string>
            {
                ["issuer"] = $@"""{issuer}""",
                ["authorization_endpoint"] = $@"""{Issuer}/v1/authorize""",
                ["token_endpoint"] = $@"""{Issuer}/v1/token""",
            };
            if (omit != null)
            {
                fields.Remove(omit);
            }

            var body = string.Join(",", fields.Select(kv => $@"""{kv.Key}"": {kv.Value}"));
            return extra is null ? $"{{{body}}}" : $"{{{body}, {extra}}}";
        }

        private static string OpenIdJson(string? extra = null)
        {
            var body = $@"""issuer"": ""{Issuer}"", ""authorization_endpoint"": ""{Issuer}/v1/authorize"",
                ""token_endpoint"": ""{Issuer}/v1/token"", ""jwks_uri"": ""{Issuer}/v1/keys"",
                ""grant_types_supported"": [""authorization_code""]";
            return extra is null ? $"{{{body}}}" : $"{{{body}, {extra}}}";
        }

        private static string JwksJson()
        {
            using var rsa = RSA.Create(2048);
            RSAParameters parameters = rsa.ExportParameters(false);
            return $@"{{""keys"": [{{""kty"": ""RSA"", ""kid"": ""test-key"", ""use"": ""sig"", ""alg"": ""RS256"",
                ""n"": ""{Base64UrlEncoder.Encode(parameters.Modulus)}"", ""e"": ""{Base64UrlEncoder.Encode(parameters.Exponent)}""}}]}}";
        }
    }
}
