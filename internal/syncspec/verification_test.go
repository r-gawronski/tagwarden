/*
Copyright 2026 The Tagwarden Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package syncspec

import (
	"strings"
	"testing"
)

func TestDecodeVerification(t *testing.T) {
	const keyless = `{"issuer":"https://issuer.example.com","subject":"ci@example.com"}`
	const root = `"trustedRoot":{"notAfter":"2099-01-01T00:00:00Z"}`
	with := func(v string) string {
		return strings.Replace(valid, `"onTagMutation"`, `"verification":`+v+`,"onTagMutation"`, 1)
	}
	for name, c := range map[string]struct {
		v  string
		ok bool
	}{
		"keys":                    {`{"action":"Block","keys":["k"]}`, true},
		"keyless with root":       {`{"action":"Report","keyless":[` + keyless + `],` + root + `}`, true},
		"keyless without root":    {`{"action":"Block","keyless":[` + keyless + `]}`, false},
		"unknown action":          {`{"action":"Warn","keys":["k"]}`, false},
		"no action":               {`{"keys":["k"]}`, false},
		"nothing to check":        {`{"action":"Block"}`, false},
		"subject and expression":  {`{"action":"Block","keyless":[{"issuer":"i","subject":"a","subjectRegExp":"a"}],` + root + `}`, false},
		"no subject":              {`{"action":"Block","keyless":[{"issuer":"i"}],` + root + `}`, false},
		"expression over the cap": {`{"action":"Block","keyless":[{"issuer":"i","subjectRegExp":"` + strings.Repeat("a", MaxSubjectRegExp+1) + `"}],` + root + `}`, false},
		"too many keys":           {`{"action":"Block","keys":[` + strings.Repeat(`"k",`, MaxVerifyKeys) + `"k"]}`, false},
		"extra field":             {`{"action":"Block","keys":["k"],"skip":true}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Decode(strings.NewReader(with(c.v)))
			if (err == nil) != c.ok {
				t.Fatalf("err %v, want ok=%v", err, c.ok)
			}
		})
	}
	s, err := Decode(strings.NewReader(valid))
	if err != nil || s.Verification != nil {
		t.Fatalf("a spec without verification must stay without: %v %+v", err, s.Verification)
	}
}
