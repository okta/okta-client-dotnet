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
using Microsoft.IdentityModel.Tokens;
using NSubstitute;
using Okta.AuthFoundation.Http;
using Okta.AuthFoundation.OAuth2;
using Okta.AuthFoundation.TokenManagement;
using Okta.OAuth2;
using Okta.OAuth2.Flows;
using Xunit;

namespace Okta.Client.Sdk.Tests
{
    public class JwtBearerFlowTests : IDisposable
    {
        private const string Assertion = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signature";

        private readonly TestHttpMessageHandler _handler;
        private readonly HttpClient _httpClient;
        private int _tokenRequests;
        private HttpStatusCode _tokenStatus = HttpStatusCode.OK;
        private string _tokenResponse = @"{""access_token"": ""resource-access-token"", ""token_type"": ""Bearer"", ""expires_in"": 3600, ""scope"": ""chat.read""}";

        public JwtBearerFlowTests()
        {
            _handler = new TestHttpMessageHandler((request, cancellationToken) =>
            {
                Interlocked.Increment(ref _tokenRequests);
                return Task.FromResult(new HttpResponseMessage(_tokenStatus)
                {
                    Content = new StringContent(_tokenResponse),
                });
            });
            _httpClient = new HttpClient(_handler);
        }

        public void Dispose()
        {
            _httpClient.Dispose();
            _handler.Dispose();
            GC.SuppressFinalize(this);
        }

        [Fact]
        public async Task StartAsync_RedeemsTheAssertionInOneTokenRequest()
        {
            var client = CreateHttpBackedClient();

            var response = await new JwtBearerFlow(client).StartAsync(Assertion);

            Assert.True(response.IsSuccess);
            Assert.Equal("resource-access-token", response.Result!.AccessToken);
            Assert.Equal("Bearer", response.Result.TokenType);
            Assert.Equal(1, _tokenRequests);
        }

        [Fact]
        public async Task StartAsync_RedeemsAnIdJag_WithTheClientsOwnAuthentication()
        {
            const string idJag = "eyJ0eXAiOiJvYXV0aC1pZC1qYWcrand0In0.eyJzdWIiOiJ1c2VyIn0.signature";
            var client = CreateClient(new ClientSecretAuthentication("resource-client-secret"));
            var captured = Capture(client);

            await new JwtBearerFlow(client).StartAsync(idJag);

            var body = await captured();
            Assert.Equal("urn:ietf:params:oauth:grant-type:jwt-bearer", body["grant_type"]);
            Assert.Equal(idJag, body["assertion"]);
            Assert.Equal("resource-client-secret", body["client_secret"]);
        }

        [Fact]
        public async Task StartAsync_WithoutContext_SendsOnlyConfigurationFlowAndGrantParameters()
        {
            var client = CreateClient(scope: new List<string> { "chat.read" });
            var captured = Capture(client);

            await new JwtBearerFlow(client, new Dictionary<string, string> { ["flow_param"] = "flow" }).StartAsync(Assertion);

            var body = await captured();
            Assert.Equal(
                new List<string> { "assertion", "client_id", "flow_param", "grant_type", "scope" },
                body.AllKeys.OrderBy(k => k, StringComparer.Ordinal));
            Assert.Equal(TestHelpers.DefaultClientId, body["client_id"]);
            Assert.Equal("chat.read", body["scope"]);
            Assert.Equal("flow", body["flow_param"]);
        }

        [Fact]
        public async Task StartAsync_WithoutScopeOrContext_SendsNoScope()
        {
            var client = CreateClient();
            var captured = Capture(client);

            await new JwtBearerFlow(client).StartAsync(Assertion);

            Assert.Null((await captured())["scope"]);
        }

        [Fact]
        public async Task StartAsync_MergesConfigurationContextAndFlowParameters_InOrder()
        {
            var client = CreateClient(scope: new List<string> { "configured.scope" });
            var captured = Capture(client);
            var flow = new JwtBearerFlow(client, new Dictionary<string, string>
            {
                ["shared"] = "from-flow",
                ["flow_only"] = "flow",
            });

            await flow.StartAsync(Assertion, new JwtBearerFlowContext
            {
                AdditionalParameters = new Dictionary<string, string>
                {
                    ["shared"] = "from-context",
                    ["context_only"] = "context",
                    ["scope"] = "context.scope",
                },
            });

            var body = await captured();
            Assert.Equal("from-flow", body["shared"]);
            Assert.Equal("flow", body["flow_only"]);
            Assert.Equal("context", body["context_only"]);
            Assert.Equal("context.scope", body["scope"]);
        }

        [Fact]
        public async Task StartAsync_GrantTypeAndAssertion_AlwaysWin()
        {
            var client = CreateClient();
            var captured = Capture(client);
            var overrides = new Dictionary<string, string>
            {
                ["grant_type"] = "password",
                ["assertion"] = "attacker-assertion",
            };

            await new JwtBearerFlow(client, overrides).StartAsync(
                Assertion,
                new JwtBearerFlowContext { AdditionalParameters = overrides });

            var body = await captured();
            Assert.Equal("urn:ietf:params:oauth:grant-type:jwt-bearer", body["grant_type"]);
            Assert.Equal(Assertion, body["assertion"]);
            Assert.Single(body.GetValues("grant_type")!);
            Assert.Single(body.GetValues("assertion")!);
        }

        [Fact]
        public async Task StartAsync_EmptyContextValues_AddNothing()
        {
            var client = CreateClient();
            var captured = Capture(client);

            await new JwtBearerFlow(client).StartAsync(Assertion, new JwtBearerFlowContext
            {
                Resource = new List<string> { string.Empty },
                AdditionalParameters = new Dictionary<string, string> { ["empty_param"] = string.Empty },
            });

            var body = await captured();
            Assert.Null(body["resource"]);
            Assert.Null(body["empty_param"]);
        }

        [Fact]
        public async Task StartAsync_SendsEachContextResourceAsItsOwnParameter()
        {
            var client = CreateClient();
            var captured = Capture(client);

            await new JwtBearerFlow(client).StartAsync(Assertion, new JwtBearerFlowContext
            {
                Resource = new List<string> { "https://api.example.com", "https://other.example.com" },
            });

            Assert.Equal(new List<string> { "https://api.example.com", "https://other.example.com" }, (await captured()).GetValues("resource"));
        }

        [Theory]
        [InlineData("")]
        [InlineData("  ")]
        public async Task StartAsync_EmptyAssertion_ThrowsBeforeAnyRequest(string assertion)
        {
            var client = CreateHttpBackedClient();
            var flow = new JwtBearerFlow(client);

            await Assert.ThrowsAsync<ArgumentException>(() => flow.StartAsync(assertion));

            Assert.Equal(0, _tokenRequests);
            Assert.False(flow.IsAuthenticating);
        }

        [Fact]
        public async Task StartAsync_InvalidGrant_ReturnsTheServerError()
        {
            _tokenStatus = HttpStatusCode.BadRequest;
            _tokenResponse = @"{""error"": ""invalid_grant"", ""error_description"": ""The assertion has expired.""}";
            var flow = new JwtBearerFlow(CreateHttpBackedClient());

            var response = await flow.StartAsync(Assertion);

            Assert.False(response.IsSuccess);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Contains("invalid_grant", response.ErrorMessage);
            Assert.False(flow.IsAuthenticating);
        }

        [Fact]
        public async Task StartAsync_NonObjectResponse_FailsLikeTheResourceOwnerFlow()
        {
            _tokenResponse = @"[""not"", ""an"", ""object""]";

            var jwtBearerError = await Record.ExceptionAsync(() => new JwtBearerFlow(CreateHttpBackedClient()).StartAsync(Assertion));
            var resourceOwnerError = await Record.ExceptionAsync(() => new ResourceOwnerFlow(CreateHttpBackedClient()).StartAsync("user", "password"));

            Assert.NotNull(jwtBearerError);
            Assert.Equal(resourceOwnerError?.GetType(), jwtBearerError.GetType());
        }

        [Fact]
        public async Task StartAsync_ThrowsFlowException_WhenAlreadyInProgress()
        {
            var release = new TaskCompletionSource<bool>();
            var client = CreateClient();
            client.ExchangeAsync(Arg.Any<OAuth2TokenRequest>(), Arg.Any<CancellationToken>()).Returns(async _ =>
            {
                await release.Task;
                return ApiResponse<Token>.Success(TestHelpers.CreateToken());
            });
            var flow = new JwtBearerFlow(client);

            var first = flow.StartAsync(Assertion);
            await Assert.ThrowsAsync<FlowException>(() => flow.StartAsync(Assertion));

            release.SetResult(true);
            await first;
            Assert.False(flow.IsAuthenticating);
        }

        private static Func<Task<NameValueCollection>> Capture(OAuth2Client client)
        {
            HttpContent? content = null;
            client.ExchangeAsync(Arg.Do<OAuth2TokenRequest>(r => content = r.Body()), Arg.Any<CancellationToken>())
                .Returns(Task.FromResult(ApiResponse<Token>.Success(TestHelpers.CreateToken())));
            return async () => HttpUtility.ParseQueryString(await content!.ReadAsStringAsync());
        }

        private static OAuth2ClientConfiguration CreateConfiguration(IClientAuthentication? authentication, List<string>? scope) =>
            new(
                TestHelpers.ExampleUri,
                TestHelpers.ExampleOpenIdConfigUri,
                TestHelpers.DefaultClientId,
                scope ?? new List<string>(),
                authentication);

        private OAuth2Client CreateClient(IClientAuthentication? authentication = null, List<string>? scope = null)
        {
            var client = Substitute.For<OAuth2Client>(CreateConfiguration(authentication, scope), _httpClient, null, null, null);
            client.FetchOpenIdConfigurationAsync(Arg.Any<CancellationToken>())
                .Returns(Task.FromResult(TestHelpers.CreateOpenIdConfiguration()));
            return client;
        }

        // Sends the token request through the real ExchangeAsync and the test handler; only discovery is stubbed.
        private OAuth2Client CreateHttpBackedClient()
        {
            var client = Substitute.ForPartsOf<OAuth2Client>(CreateConfiguration(null, null), _httpClient, null, null, null);
            client.When(x => x.FetchOpenIdConfigurationAsync(Arg.Any<CancellationToken>())).DoNotCallBase();
            client.FetchOpenIdConfigurationAsync(Arg.Any<CancellationToken>())
                .Returns(Task.FromResult(TestHelpers.CreateOpenIdConfiguration()));
            client.When(x => x.JwksAsync(Arg.Any<bool>(), Arg.Any<CancellationToken>())).DoNotCallBase();
            client.JwksAsync(Arg.Any<bool>(), Arg.Any<CancellationToken>()).Returns(Task.FromResult(new JsonWebKeySet()));
            return client;
        }
    }
}
