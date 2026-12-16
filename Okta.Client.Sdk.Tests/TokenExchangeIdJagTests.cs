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

using System.Collections.Specialized;
using System.Net;
using System.Web;
using NSubstitute;
using Okta.AuthFoundation.Http;
using Okta.AuthFoundation.OAuth2;
using Okta.AuthFoundation.TokenManagement;
using Okta.OAuth2;
using Okta.OAuth2.Flows;
using Xunit;

namespace Okta.Client.Sdk.Tests
{
    public class TokenExchangeIdJagTests : IDisposable
    {
        private const string IdJagUrn = "urn:ietf:params:oauth:token-type:id-jag";
        private const string TargetIssuer = "https://example.okta.com/oauth2/default";

        private readonly TestHttpMessageHandler _handler;
        private readonly HttpClient _httpClient;

        public TokenExchangeIdJagTests()
        {
            _handler = new TestHttpMessageHandler((request, cancellationToken) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") }));
            _httpClient = new HttpClient(_handler);
        }

        public void Dispose()
        {
            _httpClient.Dispose();
            _handler.Dispose();
            GC.SuppressFinalize(this);
        }

        [Theory]
        [InlineData("id_token", "urn:ietf:params:oauth:token-type:id_token")]
        [InlineData("custom_type", "urn:ietf:params:oauth:token-type:custom_type")]
        [InlineData(IdJagUrn, IdJagUrn)]
        [InlineData("urn:example:custom", "urn:example:custom")]
        public void TokenType_SendsShortNamesAsIetfUrns_AndFullUrnsUnchanged(string value, string expected)
        {
            Assert.Equal(expected, new TokenExchangeTokenType(value).Urn);
        }

        [Fact]
        public void TokenType_NamedValues()
        {
            Assert.Equal(IdJagUrn, TokenExchangeTokenType.IdJag.Urn);
            Assert.Equal("urn:ietf:params:oauth:token-type:id_token", TokenExchangeTokenType.IdToken.Urn);
            Assert.Equal("urn:ietf:params:oauth:token-type:access_token", TokenExchangeTokenType.AccessToken.Urn);
            Assert.Equal("urn:ietf:params:oauth:token-type:refresh_token", TokenExchangeTokenType.RefreshToken.Urn);
            Assert.Equal("urn:x-oath:params:oauth:token-type:device-secret", TokenExchangeTokenType.DeviceSecret.Urn);
        }

        [Fact]
        public void TokenType_ShortNameAndUrnAreEqual()
        {
            Assert.Equal(TokenExchangeTokenType.IdToken, new TokenExchangeTokenType("urn:ietf:params:oauth:token-type:id_token"));
            Assert.Equal(TokenExchangeTokenType.IdToken.GetHashCode(), new TokenExchangeTokenType("urn:ietf:params:oauth:token-type:id_token").GetHashCode());
        }

        [Theory]
        [InlineData("")]
        [InlineData(" ")]
        public void TokenType_RejectsEmptyValue(string value)
        {
            Assert.Throws<ArgumentException>(() => new TokenExchangeTokenType(value));
        }

        [Fact]
        public async Task StartAsync_RequestsAnIdJag_WithTheDocumentedRequest()
        {
            var client = CreateClient(new PrivateKeyJwtAuthentication("signed-client-assertion"), scope: new List<string> { "openid" });
            var captured = Capture(client);

            await new TokenExchangeFlow(client).StartAsync(
                TokenExchangeToken.Subject(TokenExchangeTokenType.IdToken, "user-id-token"),
                audience: TargetIssuer,
                scope: new List<string> { "chat.read", "chat.history" },
                requestedTokenType: TokenExchangeTokenType.IdJag);

            var body = Parse(await captured());
            Assert.Equal("urn:ietf:params:oauth:grant-type:token-exchange", body["grant_type"]);
            Assert.Equal(IdJagUrn, body["requested_token_type"]);
            Assert.Equal("user-id-token", body["subject_token"]);
            Assert.Equal("urn:ietf:params:oauth:token-type:id_token", body["subject_token_type"]);
            Assert.Equal("urn:ietf:params:oauth:client-assertion-type:jwt-bearer", body["client_assertion_type"]);
            Assert.Equal("signed-client-assertion", body["client_assertion"]);
            Assert.Equal(TargetIssuer, body["audience"]);
            Assert.Equal("chat.read chat.history", body["scope"]);
        }

        [Fact]
        public async Task StartAsync_ReturnsTheIdJagToken()
        {
            var idJag = new Token(TestHelpers.CreateTokenContext())
            {
                AccessToken = "eyJ.id-jag.sig",
                TokenType = "N_A",
                IssuedTokenType = IdJagUrn,
                ExpiresIn = 300,
            };
            var client = CreateClient();
            client.ExchangeAsync(Arg.Any<OAuth2TokenRequest>(), Arg.Any<CancellationToken>())
                .Returns(Task.FromResult(ApiResponse<Token>.Success(idJag)));

            var result = await new TokenExchangeFlow(client).StartAsync(
                TokenExchangeToken.Subject(TokenExchangeTokenType.IdToken, "user-id-token"),
                requestedTokenType: TokenExchangeTokenType.IdJag);

            Assert.Equal(GrantedTokenType.NotApplicable, result.Result!.TokenType);
            Assert.Equal(IdJagUrn, result.Result.IssuedTokenType);
        }

        [Fact]
        public async Task StartAsync_DoesNotDoublePrefixUrnTokenTypes()
        {
            var client = CreateClient();
            var captured = Capture(client);

            await new TokenExchangeFlow(client).StartAsync(
                TokenExchangeToken.Subject(TokenExchangeTokenType.IdJag, "an-id-jag"),
                requestedTokenType: new TokenExchangeTokenType(IdJagUrn));

            var body = Parse(await captured());
            Assert.Equal(IdJagUrn, body["subject_token_type"]);
            Assert.Equal(IdJagUrn, body["requested_token_type"]);
        }

        [Fact]
        public async Task StartAsync_SendsATokenTypeTheSdkDoesNotName()
        {
            var client = CreateClient();
            var captured = Capture(client);

            await new TokenExchangeFlow(client).StartAsync(
                TokenExchangeToken.Subject("saml2", "saml-assertion"),
                requestedTokenType: "urn:example:custom-token");

            var body = Parse(await captured());
            Assert.Equal("urn:ietf:params:oauth:token-type:saml2", body["subject_token_type"]);
            Assert.Equal("urn:example:custom-token", body["requested_token_type"]);
        }

        [Fact]
        public async Task StartAsync_MinimalExchange_SendsNoOptionalExchangeParameter()
        {
            var client = CreateClient();
            var captured = Capture(client);

            await new TokenExchangeFlow(client).StartAsync(TokenExchangeToken.Subject(TokenKind.IdToken, "user-id-token"));

            var body = Parse(await captured());
            Assert.Equal("user-id-token", body["subject_token"]);
            Assert.Equal("urn:ietf:params:oauth:token-type:id_token", body["subject_token_type"]);
            Assert.Null(body["requested_token_type"]);
            Assert.Null(body["resource"]);
            Assert.Null(body["audience"]);
            Assert.Null(body["actor_token"]);
            Assert.Null(body["actor_token_type"]);
        }

        [Fact]
        public async Task StartAsync_SendsEachResourceAsItsOwnParameter()
        {
            var client = CreateClient();
            var captured = Capture(client);

            await new TokenExchangeFlow(client).StartAsync(
                TokenExchangeToken.Subject(TokenKind.IdToken, "user-id-token"),
                resource: new List<string> { "https://api.example.com", "https://other.example.com" });

            var body = Parse(await captured());
            Assert.Equal(new List<string> { "https://api.example.com", "https://other.example.com" }, body.GetValues("resource"));
        }

        [Fact]
        public async Task StartAsync_ExplicitScope_ReplacesTheConfiguredScope()
        {
            var client = CreateClient(scope: new List<string> { "openid", "profile" });
            var captured = Capture(client);

            await new TokenExchangeFlow(client).StartAsync(
                TokenExchangeToken.Subject(TokenKind.IdToken, "user-id-token"),
                scope: new List<string> { "chat.read" });

            Assert.Equal("chat.read", Parse(await captured())["scope"]);
        }

        [Fact]
        public async Task StartAsync_ActorWithAnIetfType_IsSentAsAnIetfUrn()
        {
            var client = CreateClient();
            var captured = Capture(client);

            await new TokenExchangeFlow(client).StartAsync(
                TokenExchangeToken.Subject(TokenKind.IdToken, "user-id-token"),
                TokenExchangeToken.Actor(TokenKind.AccessToken, "actor-access-token"));

            var body = Parse(await captured());
            Assert.Equal("actor-access-token", body["actor_token"]);
            Assert.Equal("urn:ietf:params:oauth:token-type:access_token", body["actor_token_type"]);
        }

        [Theory]
        [InlineData("requested_token_type")]
        [InlineData("resource")]
        public async Task StartAsync_AdditionalParameterCannotReplaceAnExchangeParameter(string key)
        {
            var client = CreateClient();
            client.ExchangeAsync(Arg.Any<OAuth2TokenRequest>(), Arg.Any<CancellationToken>()).Returns(ci =>
            {
                ci.Arg<OAuth2TokenRequest>().Body();
                return Task.FromResult(ApiResponse<Token>.Success(TestHelpers.CreateToken()));
            });

            await Assert.ThrowsAsync<ArgumentException>(() => new TokenExchangeFlow(client).StartAsync(
                TokenExchangeToken.Subject(TokenKind.IdToken, "user-id-token"),
                additionalParameters: new Dictionary<string, string> { [key] = "override" }));
        }

        [Theory]
        [InlineData("")]
        [InlineData("   ")]
        public async Task StartAsync_EmptySubject_ThrowsBeforeAnyRequest(string value)
        {
            var client = CreateClient();
            var flow = new TokenExchangeFlow(client);

            await Assert.ThrowsAsync<ArgumentException>(() => flow.StartAsync(TokenExchangeToken.Subject(TokenKind.IdToken, value)));

            await client.DidNotReceive().FetchOpenIdConfigurationAsync(Arg.Any<CancellationToken>());
            await client.DidNotReceive().ExchangeAsync(Arg.Any<OAuth2TokenRequest>(), Arg.Any<CancellationToken>());
            Assert.False(flow.IsAuthenticating);
        }

        [Fact]
        public async Task StartAsync_StructuredAndFlatForms_SendTheSameRequest()
        {
            var subject = TokenExchangeToken.Subject(TokenExchangeTokenType.IdToken, "user-id-token");
            var actor = TokenExchangeToken.Actor(TokenExchangeTokenType.DeviceSecret, "device-secret");

            var flatClient = CreateClient();
            var flat = Capture(flatClient);
            await new TokenExchangeFlow(flatClient).StartAsync(
                subject,
                actor,
                audience: TargetIssuer,
                resource: new List<string> { "https://api.example.com" },
                scope: new List<string> { "chat.read" },
                requestedTokenType: TokenExchangeTokenType.IdJag,
                additionalParameters: new Dictionary<string, string> { ["custom"] = "value" });

            var structuredClient = CreateClient();
            var structured = Capture(structuredClient);
            await new TokenExchangeFlow(structuredClient).StartAsync(new TokenExchangeParameters(subject)
            {
                Actor = actor,
                Audience = TargetIssuer,
                Resource = new List<string> { "https://api.example.com" },
                Scope = new List<string> { "chat.read" },
                RequestedTokenType = TokenExchangeTokenType.IdJag,
                AdditionalParameters = new Dictionary<string, string> { ["custom"] = "value" },
            });

            Assert.Equal(await flat(), await structured());
        }

        private static Func<Task<string>> Capture(OAuth2Client client)
        {
            HttpContent? content = null;
            client.ExchangeAsync(Arg.Do<OAuth2TokenRequest>(r => content = r.Body()), Arg.Any<CancellationToken>())
                .Returns(Task.FromResult(ApiResponse<Token>.Success(TestHelpers.CreateToken())));
            return () => content!.ReadAsStringAsync();
        }

        private static NameValueCollection Parse(string body) => HttpUtility.ParseQueryString(body);

        private OAuth2Client CreateClient(IClientAuthentication? authentication = null, List<string>? scope = null)
        {
            var client = Substitute.For<OAuth2Client>(
                new OAuth2ClientConfiguration(
                    TestHelpers.ExampleUri,
                    TestHelpers.ExampleOpenIdConfigUri,
                    TestHelpers.DefaultClientId,
                    scope ?? new List<string>(),
                    authentication),
                _httpClient,
                null,
                null,
                null);
            client.FetchOpenIdConfigurationAsync(Arg.Any<CancellationToken>())
                .Returns(Task.FromResult(TestHelpers.CreateOpenIdConfiguration()));
            return client;
        }
    }
}
