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
using System.Web;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using NSubstitute;
using Okta.AuthFoundation;
using Okta.AuthFoundation.Exceptions;
using Okta.AuthFoundation.Http;
using Okta.AuthFoundation.JwtSecurity;
using Okta.AuthFoundation.OAuth2;
using Okta.AuthFoundation.TokenManagement;
using Okta.OAuth2.Flows;
using Xunit;

namespace Okta.Client.Sdk.Tests
{
    public sealed class JwtBearerAssertionTests : IDisposable
    {
        private readonly RSA _rsa = RSA.Create(2048);
        private readonly LocalSuppliedKeySigner _signer;
        private readonly HttpClient _httpClient = new(new TestHttpMessageHandler((request, cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}") })));

        public JwtBearerAssertionTests()
        {
            OktaServices.Reset();
            _signer = LocalSuppliedKeySigner.FromPem(_rsa.ExportPkcs8PrivateKeyPem(), keyId: "test-key");
        }

        public void Dispose()
        {
            OktaServices.Reset();
            _signer.Dispose();
            _rsa.Dispose();
            _httpClient.Dispose();
        }

        [Fact]
        public async Task StartAsync_SignsTheClaimsWithTheGivenSigner()
        {
            var client = CreateClient();
            var captured = Capture(client);
            var issuedAt = new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);

            await new JwtBearerFlow(client).StartAsync(
                new JwtBearerAssertionClaims
                {
                    Issuer = "agent-client",
                    Subject = "user@example.com",
                    Audience = "https://example.okta.com/oauth2/aus123/v1/token",
                    ExpiresIn = TimeSpan.FromMinutes(5),
                    IssuedAt = issuedAt,
                    JwtId = "assertion-1",
                    AdditionalClaims = new Dictionary<string, object?> { ["tenant"] = "acme" },
                },
                _signer);

            var jwt = await VerifiedAssertionAsync(await captured());
            Assert.Equal("agent-client", jwt.Issuer);
            Assert.Equal("user@example.com", jwt.Subject);
            Assert.Equal(new List<string> { "https://example.okta.com/oauth2/aus123/v1/token" }, jwt.Audiences);
            Assert.Equal(issuedAt.ToUnixTimeSeconds(), jwt.GetPayloadValue<long>("iat"));
            Assert.Equal(issuedAt.AddMinutes(5).ToUnixTimeSeconds(), jwt.GetPayloadValue<long>("exp"));
            Assert.Equal("assertion-1", jwt.Id);
            Assert.Equal("acme", jwt.GetPayloadValue<string>("tenant"));
            Assert.Equal("test-key", jwt.Kid);
        }

        [Fact]
        public async Task StartAsync_UsesTheSignersAlgorithm()
        {
            using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var ecSigner = LocalSuppliedKeySigner.FromPem(ec.ExportPkcs8PrivateKeyPem(), "ES256");
            var client = CreateClient();
            var captured = Capture(client);

            await new JwtBearerFlow(client).StartAsync(Claims(), ecSigner);

            Assert.Equal("ES256", new JsonWebToken(await captured()).Alg);
        }

        [Fact]
        public async Task StartAsync_WithoutIssuedAt_UsesCoordinatedTime()
        {
            var client = CreateClient();
            var captured = Capture(client);

            await new JwtBearerFlow(client).StartAsync(Claims(), _signer);

            long now = new DateTimeOffset(DateTime.SpecifyKind(OktaServices.Resolve<ITimeCoordinator>().Now, DateTimeKind.Utc)).ToUnixTimeSeconds();
            var jwt = new JsonWebToken(await captured());
            Assert.InRange(jwt.GetPayloadValue<long>("iat"), now - 5, now);
            Assert.Equal(300, jwt.GetPayloadValue<long>("exp") - jwt.GetPayloadValue<long>("iat"));
        }

        [Fact]
        public async Task StartAsync_WithoutAudience_UsesTheDiscoveredTokenEndpoint()
        {
            var client = CreateClient();
            var captured = Capture(client);

            await new JwtBearerFlow(client).StartAsync(Claims() with { Audience = null }, _signer);

            Assert.Equal(new List<string> { TestHelpers.ExampleTokenEndpoint.ToString() }, new JsonWebToken(await captured()).Audiences);
        }

        [Fact]
        public async Task StartAsync_WithoutJwtId_SendsNoJti()
        {
            var client = CreateClient();
            var captured = Capture(client);

            await new JwtBearerFlow(client).StartAsync(Claims() with { JwtId = null }, _signer);

            Assert.False(new JsonWebToken(await captured()).TryGetPayloadValue<string>("jti", out _));
        }

        [Fact]
        public async Task StartAsync_CapsTheLifetime()
        {
            var client = CreateClient();
            var captured = Capture(client);
            var flow = new JwtBearerFlow(client) { MaxAssertionLifetime = TimeSpan.FromMinutes(10) };

            await flow.StartAsync(Claims() with { ExpiresIn = TimeSpan.FromDays(1) }, _signer);

            var jwt = new JsonWebToken(await captured());
            Assert.Equal(600, jwt.GetPayloadValue<long>("exp") - jwt.GetPayloadValue<long>("iat"));
        }

        [Fact]
        public void MaxAssertionLifetime_DefaultsToOneHour_AndMustBePositive()
        {
            var flow = new JwtBearerFlow(CreateClient());

            Assert.Equal(TimeSpan.FromHours(1), flow.MaxAssertionLifetime);
            Assert.Throws<ArgumentOutOfRangeException>(() => flow.MaxAssertionLifetime = TimeSpan.Zero);
        }

        [Theory]
        [InlineData(0)]
        [InlineData(-60)]
        public async Task StartAsync_RejectsANonPositiveLifetime_BeforeAnyRequest(int seconds)
        {
            var client = CreateClient();
            var flow = new JwtBearerFlow(client);

            await Assert.ThrowsAsync<ArgumentException>(() => flow.StartAsync(Claims() with { ExpiresIn = TimeSpan.FromSeconds(seconds) }, _signer));

            await AssertNoRequestAsync(client, flow);
        }

        [Theory]
        [InlineData("iss")]
        [InlineData("sub")]
        [InlineData("aud")]
        [InlineData("iat")]
        [InlineData("exp")]
        [InlineData("jti")]
        public async Task StartAsync_AdditionalClaimsCannotReplaceARequiredClaim(string claim)
        {
            var client = CreateClient();
            var flow = new JwtBearerFlow(client);

            var ex = await Assert.ThrowsAsync<ArgumentException>(() => flow.StartAsync(
                Claims() with { AdditionalClaims = new Dictionary<string, object?> { [claim] = "override" } },
                _signer));

            Assert.Contains(claim, ex.Message);
            await AssertNoRequestAsync(client, flow);
        }

        [Fact]
        public async Task StartAsync_RejectsAnEmptyIssuerOrSubject()
        {
            var flow = new JwtBearerFlow(CreateClient());

            await Assert.ThrowsAsync<ArgumentException>(() => flow.StartAsync(Claims() with { Issuer = " " }, _signer));
            await Assert.ThrowsAsync<ArgumentException>(() => flow.StartAsync(Claims() with { Subject = string.Empty }, _signer));
        }

        [Fact]
        public async Task StartAsync_NullClaims_Throws()
        {
            var flow = new JwtBearerFlow(CreateClient());

            await Assert.ThrowsAsync<ArgumentNullException>(() => flow.StartAsync((JwtBearerAssertionClaims)null!, _signer));
        }

        [Fact]
        public async Task StartAsync_WithoutASigner_UsesTheSharedDefault()
        {
            OktaServices.AddSingleton<ISuppliedKeySigner>(_signer);
            var client = CreateClient();
            var captured = Capture(client);

            await new JwtBearerFlow(client).StartAsync(Claims());

            await VerifiedAssertionAsync(await captured());
        }

        [Fact]
        public async Task StartAsync_WithoutASignerOrADefault_FailsBeforeAnyRequest()
        {
            var client = CreateClient();
            var flow = new JwtBearerFlow(client);

            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => flow.StartAsync(Claims()));

            Assert.Contains("OktaServices.AddSingleton<ISuppliedKeySigner>", ex.Message);
            await AssertNoRequestAsync(client, flow);
        }

        [Fact]
        public async Task StartAsync_SignerFailure_DoesNotExposeTheSignersMessage()
        {
            var client = CreateClient();
            var flow = new JwtBearerFlow(client);
            var failing = new RecordingSigner(_ => throw new CryptographicException("private key MIIEsecret could not be used"));

            var ex = await Assert.ThrowsAsync<JwtException>(() => flow.StartAsync(Claims(), failing));

            Assert.DoesNotContain("MIIEsecret", ex.Message);
            await client.DidNotReceive().ExchangeAsync(Arg.Any<OAuth2TokenRequest>(), Arg.Any<CancellationToken>());
            Assert.False(flow.IsAuthenticating);
        }

        [Fact]
        public async Task StartAsync_HandsTheSignerTheBuiltClaims_SoItCanSelectAKey()
        {
            var client = CreateClient();
            var captured = Capture(client);
            var recording = new RecordingSigner(claims => $"signed-for-{claims["iss"]}");

            await new JwtBearerFlow(client).StartAsync(Claims(), recording);

            Assert.Equal("signed-for-agent-client", await captured());
            Assert.Equal(
                new List<string> { "aud", "exp", "iat", "iss", "jti", "sub" },
                recording.LastClaims!.Keys.OrderBy(k => k, StringComparer.Ordinal));
        }

        private static JwtBearerAssertionClaims Claims() => new()
        {
            Issuer = "agent-client",
            Subject = "user@example.com",
            Audience = "https://example.okta.com/oauth2/aus123/v1/token",
            ExpiresIn = TimeSpan.FromMinutes(5),
            JwtId = Guid.NewGuid().ToString(),
        };

        private static Func<Task<string>> Capture(OAuth2Client client)
        {
            HttpContent? content = null;
            client.ExchangeAsync(Arg.Do<OAuth2TokenRequest>(r => content = r.Body()), Arg.Any<CancellationToken>())
                .Returns(Task.FromResult(ApiResponse<Token>.Success(TestHelpers.CreateToken())));
            return async () => HttpUtility.ParseQueryString(await content!.ReadAsStringAsync())["assertion"]!;
        }

        private static async Task AssertNoRequestAsync(OAuth2Client client, JwtBearerFlow flow)
        {
            await client.DidNotReceive().FetchOpenIdConfigurationAsync(Arg.Any<CancellationToken>());
            await client.DidNotReceive().ExchangeAsync(Arg.Any<OAuth2TokenRequest>(), Arg.Any<CancellationToken>());
            Assert.False(flow.IsAuthenticating);
        }

        private async Task<JsonWebToken> VerifiedAssertionAsync(string assertion)
        {
            var result = await new JsonWebTokenHandler().ValidateTokenAsync(assertion, new TokenValidationParameters
            {
                IssuerSigningKey = new RsaSecurityKey(_rsa.ExportParameters(false)),
                ValidateIssuer = false,
                ValidateAudience = false,
                ValidateLifetime = false,
            });
            Assert.True(result.IsValid, result.Exception?.Message);
            return (JsonWebToken)result.SecurityToken;
        }

        private OAuth2Client CreateClient()
        {
            var client = Substitute.For<OAuth2Client>(TestHelpers.CreateOAuth2ClientConfiguration(), _httpClient, null, null, null);
            client.FetchOpenIdConfigurationAsync(Arg.Any<CancellationToken>())
                .Returns(Task.FromResult(TestHelpers.CreateOpenIdConfiguration()));
            return client;
        }

        private sealed class RecordingSigner : ISuppliedKeySigner
        {
            private readonly Func<IReadOnlyDictionary<string, object?>, string> _sign;

            public RecordingSigner(Func<IReadOnlyDictionary<string, object?>, string> sign) => _sign = sign;

            public string Algorithm => "RS256";

            public string? KeyId => null;

            public IReadOnlyDictionary<string, object?>? LastClaims { get; private set; }

            public Task<string> SignAsync(
                IReadOnlyDictionary<string, object?> claims,
                IReadOnlyDictionary<string, object?>? headers = null,
                CancellationToken cancellationToken = default)
            {
                LastClaims = claims;
                return Task.FromResult(_sign(claims));
            }
        }
    }
}
