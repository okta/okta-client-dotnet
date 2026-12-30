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

using Okta.AuthFoundation.Http;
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
        /// Redeems a pre-built, signed JWT assertion for tokens.
        /// </summary>
        /// <param name="assertion">The signed JWT to send as the <c>assertion</c>, such as an ID-JAG.</param>
        /// <param name="context">Optional per-request values.</param>
        /// <param name="cancellationToken">The cancellation token to observe.</param>
        /// <returns>An <see cref="ApiResponse{T}"/> containing the token, or the server's error.</returns>
        /// <exception cref="ArgumentException">The exception thrown when <paramref name="assertion"/> is empty.</exception>
        /// <exception cref="FlowException">The exception thrown when a flow is already in progress.</exception>
        public async Task<ApiResponse<Token>> StartAsync(
            string assertion,
            JwtBearerFlowContext? context = null,
            CancellationToken cancellationToken = default)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(assertion);

            StartFlow();
            try
            {
                var openIdConfig = await Client.FetchOpenIdConfigurationAsync(cancellationToken).ConfigureAwait(false);
                var scope = string.Join(" ", Client.Configuration.Scope ?? Array.Empty<string>());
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
