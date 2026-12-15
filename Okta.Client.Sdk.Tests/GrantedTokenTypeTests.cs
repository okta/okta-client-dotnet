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

using System.Text.Json;
using Okta.AuthFoundation.TokenManagement;
using Xunit;

namespace Okta.Client.Sdk.Tests
{
    public class GrantedTokenTypeTests
    {
        [Theory]
        [InlineData("Bearer")]
        [InlineData("DPoP")]
        [InlineData("N_A")]
        public void KnownValues_HaveNamedInstances(string raw)
        {
            var parsed = new GrantedTokenType(raw);

            Assert.True(parsed.IsKnown);
            Assert.Contains(parsed, new[] { GrantedTokenType.Bearer, GrantedTokenType.DPoP, GrantedTokenType.NotApplicable });
        }

        [Fact]
        public void UnknownValue_IsPreservedExactly()
        {
            var parsed = new GrantedTokenType("MAC-Custom");

            Assert.False(parsed.IsKnown);
            Assert.Equal("MAC-Custom", parsed.Value);
            Assert.Equal("MAC-Custom", parsed.ToString());
        }

        [Fact]
        public void Equality_IgnoresCase_ButValueKeepsOriginalCasing()
        {
            var parsed = new GrantedTokenType("bearer");

            Assert.Equal(GrantedTokenType.Bearer, parsed);
            Assert.True(parsed == GrantedTokenType.Bearer);
            Assert.Equal(GrantedTokenType.Bearer.GetHashCode(), parsed.GetHashCode());
            Assert.Equal("bearer", parsed.Value);
        }

        [Fact]
        public void ImplicitConversion_FromString()
        {
            GrantedTokenType parsed = "N_A";

            Assert.Equal(GrantedTokenType.NotApplicable, parsed);
        }

        [Theory]
        [InlineData("")]
        [InlineData("   ")]
        public void Constructor_RejectsEmptyValue(string raw)
        {
            Assert.Throws<ArgumentException>(() => new GrantedTokenType(raw));
        }

        [Theory]
        [InlineData("Bearer")]
        [InlineData("N_A")]
        [InlineData("SomethingNew")]
        public void Json_RoundTripsTheRawString(string raw)
        {
            var json = JsonSerializer.Serialize(new GrantedTokenType(raw));
            var parsed = JsonSerializer.Deserialize<GrantedTokenType>(json);

            Assert.Equal($"\"{raw}\"", json);
            Assert.Equal(raw, parsed.Value);
        }

        [Theory]
        [InlineData("\"\"")]
        [InlineData("null")]
        [InlineData("42")]
        public void Json_RejectsNonStringOrEmptyValue(string json)
        {
            Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<GrantedTokenType>(json));
        }
    }
}
