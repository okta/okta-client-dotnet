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
using Microsoft.IdentityModel.Tokens;
using Okta.AuthFoundation.Claims;
using Okta.AuthFoundation.Exceptions;
using Okta.AuthFoundation.TokenManagement;

namespace Okta.AuthFoundation.JwtSecurity
{
    /// <summary>
    /// Default implementation of <see cref="ITokenHashValidator"/> that validates token hashes embedded in an ID token.
    /// </summary>
    public class DefaultTokenHashValidator : ITokenHashValidator
    {
        /// <summary>
        /// Validates the access token and refresh token hashes against the claims in the provided ID token.
        /// </summary>
        /// <param name="idToken">The ID token containing the hash claims to validate against.</param>
        /// <param name="token">The token whose access and refresh token values are validated.</param>
        /// <returns>A completed task.</returns>
        /// <exception cref="JwtException">A hash claim is present and does not match, or the ID token is signed with an algorithm that has no defined hash function.</exception>
        public Task ValidateAsync(Jwt idToken, Token token)
        {
            ValidateHash(idToken, "at_hash", token.AccessToken);

            if (!string.IsNullOrEmpty(token.RefreshToken))
            {
                ValidateHash(idToken, "rt_hash", token.RefreshToken);
            }

            return Task.CompletedTask;
        }

        private static void ValidateHash(Jwt idToken, string claimName, string tokenValue)
        {
            var expectedHash = idToken.GetValue<string>(claimName);
            if (string.IsNullOrEmpty(expectedHash))
            {
                // Not every flow includes a hash claim, so an absent claim leaves nothing to compare.
                return;
            }

            // A hash claim that is present must always be verified, so an algorithm that cannot be
            // mapped to a hash function is an error rather than a reason to skip the comparison.
            var hashAlgorithm = ResolveHashAlgorithm(idToken.Algorithm);

            byte[] expectedBytes;
            try
            {
                expectedBytes = Base64UrlEncoder.DecodeBytes(expectedHash);
            }
            catch (FormatException)
            {
                throw new JwtException($"Token hash validation failed for {claimName}.");
            }

            var computedBytes = ComputeLeftHalfHash(tokenValue, hashAlgorithm);

            if (!CryptographicOperations.FixedTimeEquals(computedBytes, expectedBytes))
            {
                throw new JwtException($"Token hash validation failed for {claimName}.");
            }
        }

        /// <summary>
        /// Maps a JWS signing algorithm to the hash function used for its token hash claims.
        /// </summary>
        /// <param name="algorithm">The <c>alg</c> header value of the ID token.</param>
        /// <returns>The hash algorithm paired with <paramref name="algorithm"/>.</returns>
        /// <exception cref="JwtException">The algorithm has no defined hash function.</exception>
        internal static HashAlgorithmName ResolveHashAlgorithm(string? algorithm) => algorithm switch
        {
            SecurityAlgorithms.RsaSha256 or SecurityAlgorithms.EcdsaSha256
                or SecurityAlgorithms.RsaSsaPssSha256 or SecurityAlgorithms.HmacSha256 => HashAlgorithmName.SHA256,
            SecurityAlgorithms.RsaSha384 or SecurityAlgorithms.EcdsaSha384
                or SecurityAlgorithms.RsaSsaPssSha384 or SecurityAlgorithms.HmacSha384 => HashAlgorithmName.SHA384,
            SecurityAlgorithms.RsaSha512 or SecurityAlgorithms.EcdsaSha512
                or SecurityAlgorithms.RsaSsaPssSha512 or SecurityAlgorithms.HmacSha512 => HashAlgorithmName.SHA512,
            _ => throw new JwtException($"Unsupported JWT algorithm for hash validation: {algorithm}"),
        };

        internal static byte[] ComputeLeftHalfHash(string tokenValue, HashAlgorithmName hashAlgorithm)
        {
            var tokenBytes = Encoding.ASCII.GetBytes(tokenValue);
            var fullHash = hashAlgorithm.Name switch
            {
                nameof(HashAlgorithmName.SHA256) => SHA256.HashData(tokenBytes),
                nameof(HashAlgorithmName.SHA384) => SHA384.HashData(tokenBytes),
                nameof(HashAlgorithmName.SHA512) => SHA512.HashData(tokenBytes),
                _ => throw new JwtException($"Unsupported hash algorithm for hash validation: {hashAlgorithm.Name}"),
            };

            return fullHash[..(fullHash.Length / 2)];
        }
    }
}
