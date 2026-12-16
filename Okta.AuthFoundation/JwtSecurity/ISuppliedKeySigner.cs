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

namespace Okta.AuthFoundation.JwtSecurity
{
    /// <summary>
    /// Signs JWT claims with key material the application supplies, such as a local key, an HSM or a cloud KMS.
    /// The SDK's JWT assertions are signed through this interface.
    /// </summary>
    /// <remarks>
    /// A signer only signs: it never sees an HTTP request and never adds or changes claims. Building the claims,
    /// including <c>iat</c> and <c>exp</c>, is the caller's job. The SDK-wide default is resolved through
    /// <see cref="OktaServices"/> and can be replaced with <c>OktaServices.AddSingleton&lt;ISuppliedKeySigner&gt;(…)</c>;
    /// an operation that accepts a signer uses the one it is given instead.
    /// </remarks>
    public interface ISuppliedKeySigner
    {
        /// <summary>
        /// Gets the JWS algorithm this signer signs with, such as <c>RS256</c>.
        /// </summary>
        string Algorithm { get; }

        /// <summary>
        /// Gets the key identifier sent as the JWT header's <c>kid</c>, or <c>null</c> to send none.
        /// </summary>
        string? KeyId { get; }

        /// <summary>
        /// Signs <paramref name="claims"/> and returns a compact JWT.
        /// </summary>
        /// <param name="claims">The JWT claims, exactly as they are to be signed.</param>
        /// <param name="headers">Additional JWT header parameters, such as <c>typ</c>. They cannot set <c>alg</c>.</param>
        /// <param name="cancellationToken">The cancellation token to observe.</param>
        /// <returns>The signed JWT in compact serialization.</returns>
        Task<string> SignAsync(
            IReadOnlyDictionary<string, object?> claims,
            IReadOnlyDictionary<string, object?>? headers = null,
            CancellationToken cancellationToken = default);
    }
}
