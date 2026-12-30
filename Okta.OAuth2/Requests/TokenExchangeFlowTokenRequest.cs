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

using Okta.AuthFoundation.OAuth2;

namespace Okta.OAuth2.Requests
{
    internal class TokenExchangeFlowTokenRequest : OAuth2TokenRequest
    {
        private static readonly HashSet<string> ReservedParameters = new(StringComparer.OrdinalIgnoreCase)
        {
            "grant_type", "client_id", "scope", "audience", "resource", "requested_token_type",
            "subject_token", "subject_token_type",
            "actor_token", "actor_token_type",
        };

        private readonly IClientAuthentication _authentication;
        private readonly TokenExchangeParameters _parameters;
        private readonly string? _scope;
        private readonly string? _audience;

        internal TokenExchangeFlowTokenRequest(
            OpenIdConfiguration openIdConfig,
            string clientId,
            IClientAuthentication authentication,
            TokenExchangeParameters parameters,
            string? scope,
            string? audience)
        {
            ClientId = clientId;
            _authentication = authentication;
            Url = openIdConfig.TokenEndpoint;
            _parameters = parameters;
            _scope = scope;
            _audience = audience;
        }

        /// <summary>
        /// Builds the form body: the grant's own parameters, then the caller's additional parameters, which cannot
        /// replace a reserved one, then the subject and actor tokens and any <c>resource</c> indicators.
        /// </summary>
        /// <returns>The form-encoded request body.</returns>
        public override HttpContent Body()
        {
            var parameters = new Dictionary<string, string>
            {
                { "grant_type", "urn:ietf:params:oauth:grant-type:token-exchange" },
                { "client_id", ClientId },
            };

            if (!string.IsNullOrEmpty(_scope))
            {
                parameters["scope"] = _scope;
            }

            if (!string.IsNullOrEmpty(_audience))
            {
                parameters["audience"] = _audience;
            }

            if (_parameters.RequestedTokenType is TokenExchangeTokenType requestedTokenType)
            {
                parameters["requested_token_type"] = requestedTokenType.Urn;
            }

            if (_parameters.AdditionalParameters != null)
            {
                foreach (var kvp in _parameters.AdditionalParameters)
                {
                    if (ReservedParameters.Contains(kvp.Key))
                    {
                        throw new ArgumentException($"Additional parameter '{kvp.Key}' conflicts with a reserved parameter.", "additionalParameters");
                    }

                    parameters[kvp.Key] = kvp.Value;
                }
            }

            parameters["subject_token"] = _parameters.Subject.Value;
            parameters["subject_token_type"] = _parameters.Subject.TypeUrn;

            if (_parameters.Actor != null)
            {
                parameters["actor_token"] = _parameters.Actor.Value;
                parameters["actor_token_type"] = _parameters.Actor.TypeUrn;
            }

            _authentication.AddAuthentication(this, ClientId, parameters);

            // resource may repeat (RFC 8707), which the dictionary cannot hold.
            var fields = parameters.ToList();
            foreach (var resource in _parameters.Resource ?? Array.Empty<string>())
            {
                if (!string.IsNullOrEmpty(resource))
                {
                    fields.Add(new KeyValuePair<string, string>("resource", resource));
                }
            }

            return new FormUrlEncodedContent(fields);
        }
    }
}
