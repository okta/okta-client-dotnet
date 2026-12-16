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

namespace Okta.OAuth2
{
    /// <summary>
    /// The inputs of an RFC 8693 token exchange, for <see cref="Flows.TokenExchangeFlow.StartAsync(TokenExchangeParameters, CancellationToken)"/>.
    /// </summary>
    /// <param name="Subject">The token representing the identity being exchanged.</param>
    public sealed record TokenExchangeParameters(ITokenExchangeToken Subject)
    {
        /// <summary>
        /// Gets the token representing the acting party, such as a device secret.
        /// </summary>
        public ITokenExchangeToken? Actor { get; init; }

        /// <summary>
        /// Gets the logical name of the target service. When unset, the flow's <see cref="Flows.TokenExchangeFlow.Audience"/> is used.
        /// </summary>
        public string? Audience { get; init; }

        /// <summary>
        /// Gets the resource indicators of the target service; each is sent as its own <c>resource</c> parameter.
        /// </summary>
        public IReadOnlyList<string>? Resource { get; init; }

        /// <summary>
        /// Gets the requested scope. When unset, the client's configured scope is sent.
        /// </summary>
        public IReadOnlyList<string>? Scope { get; init; }

        /// <summary>
        /// Gets the type of token requested, such as <see cref="TokenExchangeTokenType.IdJag"/>.
        /// </summary>
        public TokenExchangeTokenType? RequestedTokenType { get; init; }

        /// <summary>
        /// Gets additional request parameters. They cannot replace a parameter the flow sets itself.
        /// </summary>
        public IReadOnlyDictionary<string, string>? AdditionalParameters { get; init; }
    }
}
