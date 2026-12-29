/*
 * Copyright © 2025 Kaleido, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
package basicauth

import (
	"encoding/json"
	"fmt"
	"path"
)

type Config struct {
	CredentialsFile string `json:"credentialsFile"`
	// AllowedMethods limits each user to the JSON-RPC methods that match one of its patterns, such as "ptx_*".
	// When it is not set every user can call every method. When it is set, a user without an entry can call none.
	AllowedMethods map[string][]string `json:"allowedMethods,omitempty"`
}

func parseConfig(configJSON string) (*Config, error) {
	var config Config
	if err := json.Unmarshal([]byte(configJSON), &config); err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}

	if config.CredentialsFile == "" {
		return nil, fmt.Errorf("credentialsFile is required")
	}

	for username, patterns := range config.AllowedMethods {
		for _, pattern := range patterns {
			if _, err := path.Match(pattern, ""); err != nil {
				return nil, fmt.Errorf("invalid method pattern %q for user %q: %w", pattern, username, err)
			}
		}
	}

	return &config, nil
}

// isAllowed checks a method against the patterns of the user
func (c *Config) isAllowed(username, method string) bool {
	if c.AllowedMethods == nil {
		return true
	}
	for _, pattern := range c.AllowedMethods[username] {
		if matched, _ := path.Match(pattern, method); matched {
			return true
		}
	}
	return false
}
