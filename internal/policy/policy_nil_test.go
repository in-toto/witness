// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package policy

import (
	"context"
	"testing"

	"github.com/in-toto/go-witness/archivista"
	"github.com/in-toto/go-witness/dsse"
	"github.com/stretchr/testify/require"
)

type valueArchivistaClient struct {
	env dsse.Envelope
}

func (v valueArchivistaClient) Download(context.Context, string) (dsse.Envelope, error) {
	return v.env, nil
}
func (v valueArchivistaClient) Store(context.Context, dsse.Envelope) (string, error) {
	return "", nil
}
func (v valueArchivistaClient) SearchGitoids(context.Context, archivista.SearchGitoidVariables) ([]string, error) {
	return nil, nil
}

func TestLoadPolicyValueArchivistaClientNoPanic(t *testing.T) {
	want := dsse.Envelope{PayloadType: "application/vnd.in-toto+json"}
	got, err := LoadPolicy(context.Background(), "nonexistent-policy-gitoid", valueArchivistaClient{env: want})
	require.NoError(t, err)
	require.Equal(t, want, got)
}
