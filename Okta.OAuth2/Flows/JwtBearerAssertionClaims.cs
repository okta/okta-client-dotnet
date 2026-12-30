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

namespace Okta.OAuth2.Flows
{
    /// <summary>
    /// The claims <see cref="JwtBearerFlow"/> builds an assertion from (RFC 7523 §3), before signing it with an
    /// <see cref="Okta.AuthFoundation.JwtSecurity.ISuppliedKeySigner"/>.
    /// </summary>
    public sealed record JwtBearerAssertionClaims
    {
        /// <summary>
        /// Gets the <c>iss</c> claim: the party that issues the assertion.
        /// </summary>
        public required string Issuer { get; init; }

        /// <summary>
        /// Gets the <c>sub</c> claim: the subject the assertion is about, which may differ from <see cref="Issuer"/>.
        /// </summary>
        public required string Subject { get; init; }

        /// <summary>
        /// Gets the <c>aud</c> claim. When unset, the authorization server's discovered token endpoint is used.
        /// </summary>
        public string? Audience { get; init; }

        /// <summary>
        /// Gets how long the assertion is valid, from <see cref="IssuedAt"/>. It must be positive, and is capped at
        /// <see cref="JwtBearerFlow.MaxAssertionLifetime"/>.
        /// </summary>
        public required TimeSpan ExpiresIn { get; init; }

        /// <summary>
        /// Gets the <c>iat</c> claim. When unset, the SDK's coordinated time is used.
        /// </summary>
        public DateTimeOffset? IssuedAt { get; init; }

        /// <summary>
        /// Gets the <c>jti</c> claim, a unique identifier that lets the server reject a replayed assertion.
        /// Supplying one is recommended.
        /// </summary>
        public string? JwtId { get; init; }

        /// <summary>
        /// Gets further claims to include. They cannot replace <c>iss</c>, <c>sub</c>, <c>aud</c>, <c>iat</c>,
        /// <c>exp</c> or <c>jti</c>.
        /// </summary>
        public IReadOnlyDictionary<string, object?>? AdditionalClaims { get; init; }
    }
}
