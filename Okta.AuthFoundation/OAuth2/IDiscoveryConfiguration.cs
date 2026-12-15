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

using Okta.AuthFoundation.Claims;

namespace Okta.AuthFoundation.OAuth2
{
    /// <summary>
    /// A discovery document describing an authorization server: either an <see cref="OpenIdConfiguration"/>
    /// (OpenID Connect Discovery 1.0) or an <see cref="OAuthAuthorizationServer"/> (RFC 8414). Fields without a
    /// typed accessor are readable by key through <see cref="IHasClaims"/>.
    /// </summary>
    public interface IDiscoveryConfiguration : IHasClaims
    {
        /// <summary>
        /// Gets the issuer identifier.
        /// </summary>
        Uri Issuer { get; }

        /// <summary>
        /// Gets the token endpoint URI.
        /// </summary>
        Uri TokenEndpoint { get; }

        /// <summary>
        /// Gets the authorization endpoint URI, or <c>null</c> when the document has none.
        /// </summary>
        Uri? AuthorizationEndpoint { get; }

        /// <summary>
        /// Gets the JWKS URI, or <c>null</c> when the document has none.
        /// </summary>
        Uri? JwksUri { get; }

        /// <summary>
        /// Gets the revocation endpoint URI, or <c>null</c> when the document has none.
        /// </summary>
        Uri? RevocationEndpoint { get; }

        /// <summary>
        /// Gets the introspection endpoint URI, or <c>null</c> when the document has none.
        /// </summary>
        Uri? IntrospectionEndpoint { get; }

        /// <summary>
        /// Gets the userinfo endpoint URI, or <c>null</c> when the document has none.
        /// </summary>
        Uri? UserInfoEndpoint { get; }

        /// <summary>
        /// Gets the device authorization endpoint URI, or <c>null</c> when the document has none.
        /// </summary>
        Uri? DeviceAuthorizationEndpoint { get; }

        /// <summary>
        /// Gets the supported scopes, or <c>null</c> when the document does not list them.
        /// </summary>
        IReadOnlyList<string>? ScopesSupported { get; }

        /// <summary>
        /// Gets the supported response types, or <c>null</c> when the document does not list them.
        /// </summary>
        IReadOnlyList<string>? ResponseTypesSupported { get; }

        /// <summary>
        /// Gets the supported grant types, or <c>null</c> when the document does not list them.
        /// </summary>
        IReadOnlyList<string>? GrantTypesSupported { get; }

        /// <summary>
        /// Gets the supported token endpoint client authentication methods, or <c>null</c> when the document
        /// does not list them.
        /// </summary>
        IReadOnlyList<string>? TokenEndpointAuthMethodsSupported { get; }
    }
}
