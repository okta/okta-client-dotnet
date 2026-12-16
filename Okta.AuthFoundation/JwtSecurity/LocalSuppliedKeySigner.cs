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
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Okta.AuthFoundation.JwtSecurity
{
    /// <summary>
    /// An <see cref="ISuppliedKeySigner"/> that signs with a private key held in memory, loaded from PEM or a JWK.
    /// Only asymmetric algorithms are allowed: <c>RS256</c>, <c>RS384</c>, <c>RS512</c>, <c>PS256</c>,
    /// <c>PS384</c>, <c>PS512</c>, <c>ES256</c>, <c>ES384</c> and <c>ES512</c>.
    /// </summary>
    public sealed class LocalSuppliedKeySigner : ISuppliedKeySigner, IDisposable
    {
        private static readonly HashSet<string> RsaAlgorithms = new(StringComparer.Ordinal)
        {
            "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
        };

        private static readonly Dictionary<string, string> EcAlgorithmCurves = new(StringComparer.Ordinal)
        {
            ["ES256"] = "nistP256",
            ["ES384"] = "nistP384",
            ["ES512"] = "nistP521",
        };

        private readonly AsymmetricAlgorithm _key;
        private readonly SigningCredentials _credentials;
        private readonly JsonWebTokenHandler _handler = new() { SetDefaultTimesOnTokenCreation = false };

        private LocalSuppliedKeySigner(AsymmetricAlgorithm key, string algorithm, string? keyId)
        {
            _key = key;
            Algorithm = algorithm;
            KeyId = string.IsNullOrWhiteSpace(keyId) ? null : keyId;

            SecurityKey securityKey = key is RSA rsa ? new RsaSecurityKey(rsa) : new ECDsaSecurityKey((ECDsa)key);
            securityKey.KeyId = KeyId;
            _credentials = new SigningCredentials(securityKey, algorithm);
        }

        /// <inheritdoc/>
        public string Algorithm { get; }

        /// <inheritdoc/>
        public string? KeyId { get; }

        /// <summary>
        /// Creates a signer from a PEM-encoded private key (PKCS#1, PKCS#8 or SEC 1).
        /// </summary>
        /// <param name="pem">The PEM text.</param>
        /// <param name="algorithm">The signing algorithm. Defaults to <c>RS256</c>.</param>
        /// <param name="keyId">The key identifier to send as <c>kid</c>, if any.</param>
        /// <returns>The signer.</returns>
        /// <exception cref="ArgumentException">
        /// Thrown when the algorithm is not allowed, or the PEM holds no private key of the type the algorithm needs.
        /// </exception>
        public static LocalSuppliedKeySigner FromPem(string pem, string algorithm = "RS256", string? keyId = null)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(pem);
            AsymmetricAlgorithm key = CreateKey(algorithm);
            try
            {
                key.ImportFromPem(pem);
            }
            catch (Exception ex) when (ex is ArgumentException or CryptographicException)
            {
                key.Dispose();
                throw new ArgumentException($"The PEM does not contain a {KeyType(algorithm)} private key usable with {algorithm}.", nameof(pem), ex);
            }

            return Create(key, algorithm, keyId);
        }

        /// <summary>
        /// Creates a signer from a PEM-encoded private key given as bytes.
        /// </summary>
        /// <param name="pem">The PEM text, UTF-8 encoded.</param>
        /// <param name="algorithm">The signing algorithm. Defaults to <c>RS256</c>.</param>
        /// <param name="keyId">The key identifier to send as <c>kid</c>, if any.</param>
        /// <returns>The signer.</returns>
        /// <exception cref="ArgumentException">
        /// Thrown when the algorithm is not allowed, or the PEM holds no private key of the type the algorithm needs.
        /// </exception>
        public static LocalSuppliedKeySigner FromPem(byte[] pem, string algorithm = "RS256", string? keyId = null)
        {
            ArgumentNullException.ThrowIfNull(pem);
            return FromPem(Encoding.UTF8.GetString(pem), algorithm, keyId);
        }

        /// <summary>
        /// Creates a signer from a file holding a PEM-encoded private key.
        /// </summary>
        /// <param name="path">The path of the PEM file.</param>
        /// <param name="algorithm">The signing algorithm. Defaults to <c>RS256</c>.</param>
        /// <param name="keyId">The key identifier to send as <c>kid</c>, if any.</param>
        /// <returns>The signer.</returns>
        /// <exception cref="ArgumentException">
        /// Thrown when the algorithm is not allowed, or the file holds no private key of the type the algorithm needs.
        /// </exception>
        public static LocalSuppliedKeySigner FromPemFile(string path, string algorithm = "RS256", string? keyId = null)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(path);
            return FromPem(File.ReadAllText(path), algorithm, keyId);
        }

        /// <summary>
        /// Creates a signer from a private JWK (RFC 7517) of type <c>RSA</c> or <c>EC</c>.
        /// </summary>
        /// <param name="jwk">The JWK as JSON.</param>
        /// <param name="algorithm">The signing algorithm. Defaults to the JWK's <c>alg</c>, then to <c>RS256</c> or <c>ES256</c> by key type.</param>
        /// <param name="keyId">The key identifier to send as <c>kid</c>. Defaults to the JWK's <c>kid</c>.</param>
        /// <returns>The signer.</returns>
        /// <exception cref="ArgumentException">
        /// Thrown when the JWK is not a private RSA or EC key, or the algorithm is not allowed for it.
        /// </exception>
        public static LocalSuppliedKeySigner FromJwk(string jwk, string? algorithm = null, string? keyId = null)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(jwk);
            JsonWebKey key;
            try
            {
                key = new JsonWebKey(jwk);
            }
            catch (Exception ex) when (ex is ArgumentException or JsonException)
            {
                throw new ArgumentException("The JWK is not valid JSON Web Key JSON.", nameof(jwk), ex);
            }

            if (string.IsNullOrEmpty(key.D))
            {
                throw new ArgumentException("The JWK does not contain a private key.", nameof(jwk));
            }

            string resolvedKeyId = keyId ?? key.Kid;
            switch (key.Kty)
            {
                case JsonWebAlgorithmsKeyTypes.RSA:
                {
                    string alg = algorithm ?? (string.IsNullOrEmpty(key.Alg) ? "RS256" : key.Alg);
                    AsymmetricAlgorithm created = CreateKey(alg);
                    if (created is not RSA rsa)
                    {
                        created.Dispose();
                        throw new ArgumentException($"The algorithm '{alg}' cannot sign with an RSA key.", nameof(algorithm));
                    }

                    try
                    {
                        rsa.ImportParameters(new RSAParameters
                        {
                            Modulus = Base64UrlEncoder.DecodeBytes(key.N),
                            Exponent = Base64UrlEncoder.DecodeBytes(key.E),
                            D = Base64UrlEncoder.DecodeBytes(key.D),
                            P = Decode(key.P),
                            Q = Decode(key.Q),
                            DP = Decode(key.DP),
                            DQ = Decode(key.DQ),
                            InverseQ = Decode(key.QI),
                        });
                    }
                    catch (Exception ex) when (ex is ArgumentException or CryptographicException or FormatException)
                    {
                        rsa.Dispose();
                        throw new ArgumentException("The JWK is not a usable RSA private key.", nameof(jwk), ex);
                    }

                    return Create(rsa, alg, resolvedKeyId);
                }

                case JsonWebAlgorithmsKeyTypes.EllipticCurve:
                {
                    string alg = algorithm ?? (string.IsNullOrEmpty(key.Alg) ? "ES256" : key.Alg);
                    AsymmetricAlgorithm created = CreateKey(alg);
                    if (created is not ECDsa ec)
                    {
                        created.Dispose();
                        throw new ArgumentException($"The algorithm '{alg}' cannot sign with an EC key.", nameof(algorithm));
                    }

                    try
                    {
                        ec.ImportParameters(new ECParameters
                        {
                            Curve = ECCurve.CreateFromFriendlyName(EcAlgorithmCurves[alg]),
                            Q = new ECPoint { X = Base64UrlEncoder.DecodeBytes(key.X), Y = Base64UrlEncoder.DecodeBytes(key.Y) },
                            D = Base64UrlEncoder.DecodeBytes(key.D),
                        });
                    }
                    catch (Exception ex) when (ex is ArgumentException or CryptographicException or FormatException)
                    {
                        ec.Dispose();
                        throw new ArgumentException($"The JWK is not a usable EC private key for {alg}.", nameof(jwk), ex);
                    }

                    return Create(ec, alg, resolvedKeyId);
                }

                default:
                    throw new ArgumentException($"The JWK key type '{key.Kty}' is not supported; use RSA or EC.", nameof(jwk));
            }
        }

        /// <inheritdoc/>
        /// <exception cref="ArgumentException">Thrown when <paramref name="headers"/> sets <c>alg</c>, or sets <c>kid</c> while <see cref="KeyId"/> is set.</exception>
        public Task<string> SignAsync(
            IReadOnlyDictionary<string, object?> claims,
            IReadOnlyDictionary<string, object?>? headers = null,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(claims);
            cancellationToken.ThrowIfCancellationRequested();

            var headerClaims = new Dictionary<string, object>(StringComparer.Ordinal);
            foreach (var header in headers ?? Enumerable.Empty<KeyValuePair<string, object?>>())
            {
                if (header.Key == JwtHeaderParameterNames.Alg)
                {
                    throw new ArgumentException("The 'alg' header is set by the signer and cannot be overridden.", nameof(headers));
                }

                if (header.Key == JwtHeaderParameterNames.Kid && KeyId != null)
                {
                    throw new ArgumentException("The 'kid' header is set from KeyId and cannot be overridden.", nameof(headers));
                }

                if (header.Value != null)
                {
                    headerClaims[header.Key] = header.Value;
                }
            }

            string payload = JsonSerializer.Serialize(claims);
            return Task.FromResult(_handler.CreateToken(payload, _credentials, headerClaims));
        }

        /// <summary>
        /// Releases the private key.
        /// </summary>
        public void Dispose()
        {
            _key.Dispose();
        }

        /// <inheritdoc/>
        public override string ToString() => $"LocalSuppliedKeySigner(alg={Algorithm}, kid={KeyId ?? "(none)"})";

        private static string KeyType(string algorithm) => RsaAlgorithms.Contains(algorithm) ? "RSA" : "EC";

        private static AsymmetricAlgorithm CreateKey(string algorithm)
        {
            if (RsaAlgorithms.Contains(algorithm))
            {
                return RSA.Create();
            }

            if (EcAlgorithmCurves.ContainsKey(algorithm))
            {
                return ECDsa.Create();
            }

            throw new ArgumentException(
                $"The algorithm '{algorithm}' is not allowed. Use one of RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384 or ES512.",
                nameof(algorithm));
        }

        // Fails construction when the key is public-only, or an EC key's curve does not match the algorithm.
        private static LocalSuppliedKeySigner Create(AsymmetricAlgorithm key, string algorithm, string? keyId)
        {
            try
            {
                if (key is RSA rsa)
                {
                    rsa.ExportParameters(includePrivateParameters: true);
                }
                else if (key is ECDsa ec)
                {
                    ECParameters parameters = ec.ExportParameters(includePrivateParameters: true);
                    string? expectedOid = ECCurve.CreateFromFriendlyName(EcAlgorithmCurves[algorithm]).Oid.Value;
                    if (!string.Equals(parameters.Curve.Oid?.Value, expectedOid, StringComparison.Ordinal))
                    {
                        throw new ArgumentException($"The EC key's curve does not match {algorithm}.", nameof(algorithm));
                    }
                }
            }
            catch (CryptographicException ex)
            {
                key.Dispose();
                throw new ArgumentException($"The key is not a {KeyType(algorithm)} private key.", nameof(key), ex);
            }
            catch (ArgumentException)
            {
                key.Dispose();
                throw;
            }

            return new LocalSuppliedKeySigner(key, algorithm, keyId);
        }

        private static byte[]? Decode(string? value) => string.IsNullOrEmpty(value) ? null : Base64UrlEncoder.DecodeBytes(value);
    }
}
