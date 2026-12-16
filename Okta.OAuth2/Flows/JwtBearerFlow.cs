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

using Okta.AuthFoundation;
using Okta.AuthFoundation.Exceptions;
using Okta.AuthFoundation.Http;
using Okta.AuthFoundation.JwtSecurity;
using Okta.AuthFoundation.OAuth2;
using Okta.AuthFoundation.TokenManagement;
using Okta.OAuth2.Requests;

namespace Okta.OAuth2.Flows
{
    /// <summary>
    /// Implements the JWT bearer authorization grant (RFC 7523): redeems a signed JWT assertion, such as an
    /// Identity Assertion JWT (ID-JAG), for tokens in a single token request.
    /// </summary>
    /// <remarks>
    /// The assertion is the grant itself. The client still authenticates with its configured
    /// <see cref="OAuth2ClientConfiguration.Authentication"/>, which is unrelated to the assertion.
    /// </remarks>
    public class JwtBearerFlow : AuthenticationFlow
    {
        private static readonly HashSet<string> ReservedClaims = new(StringComparer.Ordinal)
        {
            "iss", "sub", "aud", "iat", "exp", "jti",
        };

        private TimeSpan _maxAssertionLifetime = TimeSpan.FromHours(1);

        /// <summary>
        /// Initializes a new instance of the <see cref="JwtBearerFlow"/> class.
        /// </summary>
        /// <param name="client">The OAuth2 client for the authorization server that redeems the assertion.</param>
        /// <param name="additionalParameters">Parameters added to every request this flow sends.</param>
        public JwtBearerFlow(OAuth2Client client, IReadOnlyDictionary<string, string>? additionalParameters = null)
        {
            ArgumentNullException.ThrowIfNull(client);
            Client = client;
            AdditionalParameters = additionalParameters;
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="JwtBearerFlow"/> class from an <see cref="OktaConfiguration"/>.
        /// </summary>
        /// <param name="config">The Okta configuration.</param>
        public JwtBearerFlow(OktaConfiguration config)
            : this(new OAuth2Client(config.ToOAuth2ClientConfiguration()))
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="JwtBearerFlow"/> class by loading configuration
        /// from the default <c>Okta.json</c> file.
        /// </summary>
        /// <exception cref="Okta.AuthFoundation.Exceptions.OktaConfigurationException">The exception thrown when the configuration file is not found or invalid.</exception>
        public JwtBearerFlow()
            : this(OktaConfiguration.LoadDefault())
        {
        }

        /// <summary>
        /// Gets the parameters added to every request this flow sends. They override the context's parameters, and
        /// cannot replace <c>grant_type</c> or <c>assertion</c>.
        /// </summary>
        public IReadOnlyDictionary<string, string>? AdditionalParameters { get; }

        /// <summary>
        /// Gets or sets the longest lifetime an assertion built from <see cref="JwtBearerAssertionClaims"/> may have.
        /// A longer <see cref="JwtBearerAssertionClaims.ExpiresIn"/> is reduced to it. Defaults to one hour.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">Thrown when set to zero or a negative value.</exception>
        public TimeSpan MaxAssertionLifetime
        {
            get => _maxAssertionLifetime;
            set
            {
                ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(value, TimeSpan.Zero);
                _maxAssertionLifetime = value;
            }
        }

        /// <summary>
        /// Redeems a pre-built, signed JWT assertion for tokens.
        /// </summary>
        /// <param name="assertion">The signed JWT to send as the <c>assertion</c>, such as an ID-JAG.</param>
        /// <param name="context">Optional per-request values.</param>
        /// <param name="cancellationToken">The cancellation token to observe.</param>
        /// <returns>An <see cref="ApiResponse{T}"/> containing the token, or the server's error.</returns>
        /// <exception cref="ArgumentException">The exception thrown when <paramref name="assertion"/> is empty.</exception>
        /// <exception cref="FlowException">The exception thrown when a flow is already in progress.</exception>
        public Task<ApiResponse<Token>> StartAsync(
            string assertion,
            JwtBearerFlowContext? context = null,
            CancellationToken cancellationToken = default)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(assertion);

            return SendAsync((_, _) => Task.FromResult(assertion), context, cancellationToken);
        }

        /// <summary>
        /// Builds an assertion from <paramref name="claims"/>, signs it, and redeems it for tokens.
        /// </summary>
        /// <param name="claims">The assertion's claims.</param>
        /// <param name="signer">The signer to use. When <c>null</c>, the SDK-wide default from <see cref="OktaServices"/> is used.</param>
        /// <param name="context">Optional per-request values.</param>
        /// <param name="cancellationToken">The cancellation token to observe.</param>
        /// <returns>An <see cref="ApiResponse{T}"/> containing the token, or the server's error.</returns>
        /// <exception cref="ArgumentException">
        /// The exception thrown when <see cref="JwtBearerAssertionClaims.ExpiresIn"/> is not positive, a required claim
        /// is empty, or <see cref="JwtBearerAssertionClaims.AdditionalClaims"/> tries to replace a required claim.
        /// </exception>
        /// <exception cref="InvalidOperationException">
        /// The exception thrown, before any request, when no signer is given and no default signer is configured.
        /// </exception>
        /// <exception cref="JwtException">The exception thrown when the signer fails.</exception>
        /// <exception cref="FlowException">The exception thrown when a flow is already in progress.</exception>
        public Task<ApiResponse<Token>> StartAsync(
            JwtBearerAssertionClaims claims,
            ISuppliedKeySigner? signer = null,
            JwtBearerFlowContext? context = null,
            CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(claims);
            ArgumentException.ThrowIfNullOrWhiteSpace(claims.Issuer, nameof(claims));
            ArgumentException.ThrowIfNullOrWhiteSpace(claims.Subject, nameof(claims));
            if (claims.ExpiresIn <= TimeSpan.Zero)
            {
                throw new ArgumentException("The assertion's ExpiresIn must be positive.", nameof(claims));
            }

            var reserved = claims.AdditionalClaims?.Keys.FirstOrDefault(ReservedClaims.Contains);
            if (reserved != null)
            {
                throw new ArgumentException($"AdditionalClaims cannot replace the '{reserved}' claim.", nameof(claims));
            }

            ISuppliedKeySigner resolvedSigner = signer ?? OktaServices.Resolve<ISuppliedKeySigner>();
            if (resolvedSigner is DefaultSuppliedKeySigner)
            {
                throw new InvalidOperationException(
                    "No signer was given and no default ISuppliedKeySigner is configured. Pass a signer, or register " +
                    "one with OktaServices.AddSingleton<ISuppliedKeySigner>(...).");
            }

            return SendAsync(
                (openIdConfig, token) => SignAsync(claims, resolvedSigner, openIdConfig.TokenEndpoint, token),
                context,
                cancellationToken);
        }

        private async Task<string> SignAsync(
            JwtBearerAssertionClaims claims,
            ISuppliedKeySigner signer,
            Uri tokenEndpoint,
            CancellationToken cancellationToken)
        {
            DateTimeOffset issuedAt = claims.IssuedAt
                ?? new DateTimeOffset(DateTime.SpecifyKind(OktaServices.Resolve<ITimeCoordinator>().Now, DateTimeKind.Utc));
            TimeSpan lifetime = claims.ExpiresIn < MaxAssertionLifetime ? claims.ExpiresIn : MaxAssertionLifetime;

            var payload = new Dictionary<string, object?>(StringComparer.Ordinal);
            foreach (var claim in claims.AdditionalClaims ?? new Dictionary<string, object?>())
            {
                payload[claim.Key] = claim.Value;
            }

            payload["iss"] = claims.Issuer;
            payload["sub"] = claims.Subject;
            payload["aud"] = string.IsNullOrWhiteSpace(claims.Audience) ? tokenEndpoint.ToString() : claims.Audience;
            payload["iat"] = issuedAt.ToUnixTimeSeconds();
            payload["exp"] = issuedAt.Add(lifetime).ToUnixTimeSeconds();
            if (!string.IsNullOrWhiteSpace(claims.JwtId))
            {
                payload["jti"] = claims.JwtId;
            }

            try
            {
                return await signer.SignAsync(payload, cancellationToken: cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // The signer's own message may describe its key, so it is kept only as the inner exception.
                throw new JwtException($"Signing the JWT bearer assertion with {signer.Algorithm} failed.", ex);
            }
        }

        private async Task<ApiResponse<Token>> SendAsync(
            Func<OpenIdConfiguration, CancellationToken, Task<string>> assertionFactory,
            JwtBearerFlowContext? context,
            CancellationToken cancellationToken)
        {
            StartFlow();
            try
            {
                var openIdConfig = await Client.FetchOpenIdConfigurationAsync(cancellationToken).ConfigureAwait(false);
                var assertion = await assertionFactory(openIdConfig, cancellationToken).ConfigureAwait(false);
                var scope = string.Join(" ", Client.Configuration.Scope ?? new List<string>());
                var request = new JwtBearerFlowTokenRequest(
                    openIdConfig,
                    Client.Configuration.ClientId,
                    Client.Configuration.Authentication,
                    scope,
                    assertion,
                    context,
                    AdditionalParameters);
                return await Client.ExchangeAsync(request, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                Reset();
            }
        }
    }
}
