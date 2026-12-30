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

namespace Okta.AuthFoundation.OAuth2
{
    /// <summary>
    /// Represents an API request to retrieve authorization server metadata (RFC 8414).
    /// </summary>
    internal class OAuthAuthorizationServerRequest : ApiRequest<OAuthAuthorizationServer>
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="OAuthAuthorizationServerRequest"/> class.
        /// </summary>
        /// <param name="metadataUrl">
        /// The metadata URL, as resolved by <see cref="OAuth2ClientConfiguration.AuthorizationServerMetadataUrl"/>.
        /// </param>
        internal OAuthAuthorizationServerRequest(Uri metadataUrl)
        {
            Method = HttpMethod.Get;
            Url = metadataUrl;
        }
    }
}
