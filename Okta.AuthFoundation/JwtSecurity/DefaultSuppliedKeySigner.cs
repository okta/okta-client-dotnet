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
    /// The SDK-wide default <see cref="ISuppliedKeySigner"/> until the application registers its own. It refuses
    /// to sign, so an operation that needs a signer and was given none fails at once.
    /// </summary>
    public sealed class DefaultSuppliedKeySigner : ISuppliedKeySigner
    {
        /// <summary>
        /// The message reported when an operation needs a signer and none is configured. Callers that fail before
        /// reaching <see cref="SignAsync"/> report the same message.
        /// </summary>
        public const string NotConfiguredMessage =
            "No ISuppliedKeySigner is configured. Pass a signer to the operation, or register a default with " +
            "OktaServices.AddSingleton<ISuppliedKeySigner>(...), for example a LocalSuppliedKeySigner.";

        /// <inheritdoc/>
        /// <remarks>Empty, since no key is configured.</remarks>
        public string Algorithm => string.Empty;

        /// <inheritdoc/>
        public string? KeyId => null;

        /// <inheritdoc/>
        /// <exception cref="InvalidOperationException">Always thrown: no signer is configured.</exception>
        public Task<string> SignAsync(
            IReadOnlyDictionary<string, object?> claims,
            IReadOnlyDictionary<string, object?>? headers = null,
            CancellationToken cancellationToken = default)
        {
            throw new InvalidOperationException(NotConfiguredMessage);
        }
    }
}
