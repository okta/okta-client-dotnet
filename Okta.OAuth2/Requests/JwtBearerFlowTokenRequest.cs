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
using Okta.OAuth2.Flows;

namespace Okta.OAuth2.Requests
{
    /// <summary>
    /// Represents a token request for the JWT bearer grant (RFC 7523).
    /// </summary>
    internal class JwtBearerFlowTokenRequest : OAuth2TokenRequest
    {
        private const string GrantType = "urn:ietf:params:oauth:grant-type:jwt-bearer";

        private readonly IClientAuthentication _authentication;
        private readonly string? _scope;
        private readonly string _assertion;
        private readonly JwtBearerFlowContext? _context;
        private readonly IReadOnlyDictionary<string, string>? _flowParameters;

        /// <summary>
        /// Initializes a new instance of the <see cref="JwtBearerFlowTokenRequest"/> class.
        /// </summary>
        /// <param name="openIdConfiguration">The discovery document that supplies the token endpoint.</param>
        /// <param name="clientId">The client ID.</param>
        /// <param name="authentication">The client authentication to add to the request.</param>
        /// <param name="scope">The space-separated configured scope, or <c>null</c>.</param>
        /// <param name="assertion">The signed JWT sent as <c>assertion</c>.</param>
        /// <param name="context">The optional per-request context.</param>
        /// <param name="flowParameters">The flow-level additional parameters.</param>
        internal JwtBearerFlowTokenRequest(
            OpenIdConfiguration openIdConfiguration,
            string clientId,
            IClientAuthentication authentication,
            string? scope,
            string assertion,
            JwtBearerFlowContext? context,
            IReadOnlyDictionary<string, string>? flowParameters)
        {
            ClientId = clientId;
            Url = openIdConfiguration.TokenEndpoint;
            _authentication = authentication;
            _scope = scope;
            _assertion = assertion;
            _context = context;
            _flowParameters = flowParameters;
        }

        /// <summary>
        /// Builds the form body: configuration, then context, then flow-level parameters, with the grant's own
        /// <c>grant_type</c> and <c>assertion</c> last so that they always win.
        /// </summary>
        /// <returns>The form-encoded request body.</returns>
        public override HttpContent Body()
        {
            var parameters = new Dictionary<string, string> { { "client_id", ClientId } };

            if (!string.IsNullOrEmpty(_scope))
            {
                parameters["scope"] = _scope;
            }

            Merge(parameters, _context?.AdditionalParameters);
            Merge(parameters, _flowParameters);

            parameters["grant_type"] = GrantType;
            parameters["assertion"] = _assertion;

            _authentication.AddAuthentication(this, ClientId, parameters);

            // resource may repeat (RFC 8707), which the dictionary cannot hold.
            var fields = parameters.ToList();
            foreach (var resource in _context?.Resource ?? Array.Empty<string>())
            {
                if (!string.IsNullOrEmpty(resource))
                {
                    fields.Add(new KeyValuePair<string, string>("resource", resource));
                }
            }

            return new FormUrlEncodedContent(fields);
        }

        private static void Merge(Dictionary<string, string> parameters, IReadOnlyDictionary<string, string>? source)
        {
            if (source is null)
            {
                return;
            }

            foreach (var kvp in source)
            {
                if (!string.IsNullOrEmpty(kvp.Value))
                {
                    parameters[kvp.Key] = kvp.Value;
                }
            }
        }
    }
}
