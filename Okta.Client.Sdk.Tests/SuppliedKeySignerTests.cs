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

using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Okta.AuthFoundation.JwtSecurity;
using Xunit;

namespace Okta.Client.Sdk.Tests
{
    public class SuppliedKeySignerTests
    {
        private static readonly Dictionary<string, object?> Claims = new()
        {
            ["iss"] = "client-id",
            ["sub"] = "client-id",
            ["aud"] = "https://example.okta.com/oauth2/v1/token",
            ["iat"] = 1_700_000_000L,
            ["exp"] = 1_700_000_300L,
            ["jti"] = "unique-id",
        };

        [Theory]
        [InlineData("RS256")]
        [InlineData("RS384")]
        [InlineData("RS512")]
        [InlineData("PS256")]
        [InlineData("PS384")]
        [InlineData("PS512")]
        public async Task RsaPem_SignsAVerifiableJwt(string algorithm)
        {
            using var rsa = RSA.Create(2048);
            using var signer = LocalSuppliedKeySigner.FromPem(rsa.ExportPkcs8PrivateKeyPem(), algorithm);

            string jwt = await signer.SignAsync(Claims);

            await AssertVerifiesAsync(jwt, new RsaSecurityKey(rsa.ExportParameters(false)), algorithm);
        }

        [Theory]
        [InlineData("ES256", "nistP256")]
        [InlineData("ES384", "nistP384")]
        [InlineData("ES512", "nistP521")]
        public async Task EcPem_SignsAVerifiableJwt(string algorithm, string curve)
        {
            using var ec = ECDsa.Create(ECCurve.CreateFromFriendlyName(curve));
            using var signer = LocalSuppliedKeySigner.FromPem(ec.ExportPkcs8PrivateKeyPem(), algorithm);

            string jwt = await signer.SignAsync(Claims);

            await AssertVerifiesAsync(jwt, new ECDsaSecurityKey(ECDsa.Create(ec.ExportParameters(false))), algorithm);
        }

        [Fact]
        public async Task Pkcs1RsaPem_IsAccepted()
        {
            using var rsa = RSA.Create(2048);
            using var signer = LocalSuppliedKeySigner.FromPem(rsa.ExportRSAPrivateKeyPem());

            Assert.Equal("RS256", signer.Algorithm);
            Assert.NotEmpty(await signer.SignAsync(Claims));
        }

        [Fact]
        public async Task PemBytes_AndPemFile_AreAccepted()
        {
            using var rsa = RSA.Create(2048);
            string pem = rsa.ExportPkcs8PrivateKeyPem();
            string path = Path.GetTempFileName();
            try
            {
                await File.WriteAllTextAsync(path, pem);
                using var fromBytes = LocalSuppliedKeySigner.FromPem(System.Text.Encoding.UTF8.GetBytes(pem));
                using var fromFile = LocalSuppliedKeySigner.FromPemFile(path);

                Assert.NotEmpty(await fromBytes.SignAsync(Claims));
                Assert.NotEmpty(await fromFile.SignAsync(Claims));
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public async Task RsaJwk_SignsAVerifiableJwt_UsingItsAlgAndKid()
        {
            using var rsa = RSA.Create(2048);
            RSAParameters p = rsa.ExportParameters(true);
            string jwk = $@"{{""kty"": ""RSA"", ""alg"": ""RS384"", ""kid"": ""jwk-kid"",
                ""n"": ""{B64(p.Modulus)}"", ""e"": ""{B64(p.Exponent)}"", ""d"": ""{B64(p.D)}"",
                ""p"": ""{B64(p.P)}"", ""q"": ""{B64(p.Q)}"", ""dp"": ""{B64(p.DP)}"", ""dq"": ""{B64(p.DQ)}"", ""qi"": ""{B64(p.InverseQ)}""}}";

            using var signer = LocalSuppliedKeySigner.FromJwk(jwk);
            string jwt = await signer.SignAsync(Claims);

            Assert.Equal("RS384", signer.Algorithm);
            Assert.Equal("jwk-kid", new JsonWebToken(jwt).Kid);
            await AssertVerifiesAsync(jwt, new RsaSecurityKey(rsa.ExportParameters(false)), "RS384");
        }

        [Fact]
        public async Task EcJwk_SignsAVerifiableJwt()
        {
            using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            ECParameters p = ec.ExportParameters(true);
            string jwk = $@"{{""kty"": ""EC"", ""crv"": ""P-256"", ""x"": ""{B64(p.Q.X)}"", ""y"": ""{B64(p.Q.Y)}"", ""d"": ""{B64(p.D)}""}}";

            using var signer = LocalSuppliedKeySigner.FromJwk(jwk);
            string jwt = await signer.SignAsync(Claims);

            Assert.Equal("ES256", signer.Algorithm);
            await AssertVerifiesAsync(jwt, new ECDsaSecurityKey(ECDsa.Create(ec.ExportParameters(false))), "ES256");
        }

        [Fact]
        public void PublicOnlyJwk_IsRejected()
        {
            using var rsa = RSA.Create(2048);
            RSAParameters p = rsa.ExportParameters(false);
            string jwk = $@"{{""kty"": ""RSA"", ""n"": ""{B64(p.Modulus)}"", ""e"": ""{B64(p.Exponent)}""}}";

            Assert.Throws<ArgumentException>(() => LocalSuppliedKeySigner.FromJwk(jwk));
        }

        [Theory]
        [InlineData("none")]
        [InlineData("HS256")]
        [InlineData("RS1")]
        [InlineData("")]
        public void AlgorithmOutsideTheAllowList_IsRejected(string algorithm)
        {
            using var rsa = RSA.Create(2048);

            Assert.Throws<ArgumentException>(() => LocalSuppliedKeySigner.FromPem(rsa.ExportPkcs8PrivateKeyPem(), algorithm));
        }

        [Fact]
        public void PublicKeyPem_IsRejected()
        {
            using var rsa = RSA.Create(2048);

            Assert.Throws<ArgumentException>(() => LocalSuppliedKeySigner.FromPem(rsa.ExportSubjectPublicKeyInfoPem()));
        }

        [Fact]
        public void KeyTypeThatDoesNotMatchTheAlgorithm_IsRejected()
        {
            using var rsa = RSA.Create(2048);
            using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            Assert.Throws<ArgumentException>(() => LocalSuppliedKeySigner.FromPem(rsa.ExportPkcs8PrivateKeyPem(), "ES256"));
            Assert.Throws<ArgumentException>(() => LocalSuppliedKeySigner.FromPem(ec.ExportPkcs8PrivateKeyPem(), "RS256"));
            Assert.Throws<ArgumentException>(() => LocalSuppliedKeySigner.FromPem(ec.ExportPkcs8PrivateKeyPem(), "ES384"));
        }

        [Fact]
        public void InvalidPem_ErrorDoesNotContainTheInput()
        {
            const string garbage = "-----BEGIN PRIVATE KEY-----\nTk9UQUtFWVNFQ1JFVE1BVEVSSUFM\n-----END PRIVATE KEY-----";

            var ex = Assert.Throws<ArgumentException>(() => LocalSuppliedKeySigner.FromPem(garbage));

            Assert.DoesNotContain("Tk9UQUtFWVNFQ1JFVE1BVEVSSUFM", ex.ToString());
        }

        [Fact]
        public async Task KeyId_IsSentAsKid()
        {
            using var rsa = RSA.Create(2048);
            using var signer = LocalSuppliedKeySigner.FromPem(rsa.ExportPkcs8PrivateKeyPem(), keyId: "key-1");

            var jwt = new JsonWebToken(await signer.SignAsync(Claims));

            Assert.Equal("key-1", jwt.Kid);
            Assert.Equal("RS256", jwt.Alg);
        }

        [Fact]
        public async Task WithoutKeyId_NoKidIsSent()
        {
            using var rsa = RSA.Create(2048);
            using var signer = LocalSuppliedKeySigner.FromPem(rsa.ExportPkcs8PrivateKeyPem());

            var jwt = new JsonWebToken(await signer.SignAsync(Claims));

            Assert.False(jwt.TryGetHeaderValue<string>("kid", out _));
        }

        [Fact]
        public async Task Sign_AddsNoClaims_AndKeepsTheGivenOnes()
        {
            using var rsa = RSA.Create(2048);
            using var signer = LocalSuppliedKeySigner.FromPem(rsa.ExportPkcs8PrivateKeyPem());

            var jwt = new JsonWebToken(await signer.SignAsync(new Dictionary<string, object?> { ["sub"] = "user" }));

            Assert.Equal(new List<string> { "sub" }, jwt.Claims.Select(c => c.Type).Distinct());
        }

        [Fact]
        public async Task Sign_IncludesExtraHeaders()
        {
            using var rsa = RSA.Create(2048);
            using var signer = LocalSuppliedKeySigner.FromPem(rsa.ExportPkcs8PrivateKeyPem());

            var jwt = new JsonWebToken(await signer.SignAsync(Claims, new Dictionary<string, object?> { ["typ"] = "custom+jwt" }));

            Assert.Equal("custom+jwt", jwt.Typ);
        }

        [Fact]
        public async Task Sign_RejectsAnAlgHeader()
        {
            using var rsa = RSA.Create(2048);
            using var signer = LocalSuppliedKeySigner.FromPem(rsa.ExportPkcs8PrivateKeyPem());

            await Assert.ThrowsAsync<ArgumentException>(() => signer.SignAsync(Claims, new Dictionary<string, object?> { ["alg"] = "none" }));
        }

        [Fact]
        public void ToString_DoesNotExposeKeyMaterial()
        {
            using var rsa = RSA.Create(2048);
            using var signer = LocalSuppliedKeySigner.FromPem(rsa.ExportPkcs8PrivateKeyPem(), keyId: "key-1");

            Assert.Equal("LocalSuppliedKeySigner(alg=RS256, kid=key-1)", signer.ToString());
        }

        [Fact]
        public async Task DefaultSigner_FailsAtFirstUse()
        {
            var signer = new DefaultSuppliedKeySigner();

            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => signer.SignAsync(Claims));
            Assert.Contains("OktaServices.AddSingleton<ISuppliedKeySigner>", ex.Message);
        }

        private static string B64(byte[]? bytes) => Base64UrlEncoder.Encode(bytes);

        private static async Task AssertVerifiesAsync(string jwt, SecurityKey publicKey, string algorithm)
        {
            var result = await new JsonWebTokenHandler().ValidateTokenAsync(jwt, new TokenValidationParameters
            {
                IssuerSigningKey = publicKey,
                ValidAlgorithms = new[] { algorithm },
                ValidateIssuer = false,
                ValidateAudience = false,
                ValidateLifetime = false,
            });

            Assert.True(result.IsValid, result.Exception?.Message);
            var token = (JsonWebToken)result.SecurityToken;
            Assert.Equal(algorithm, token.Alg);
            Assert.Equal("client-id", token.Subject);
            Assert.Equal("unique-id", token.Id);
        }
    }
}
