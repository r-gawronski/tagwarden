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

package registry

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// MaxThrottleWait caps one wait for a throttled request, whatever
// Retry-After says. ThrottleRetries bounds the retries of one request, so a
// request waits 4 minutes at most; ThrottleBudget bounds a whole run.
// Both are hooks for tests only, like Backoff.
var (
	MaxThrottleWait = time.Minute
	ThrottleRetries = 4
	// ThrottleBudget is the total wait for throttled requests in one run,
	// shared by every transport of the run through its Window. When a
	// wait does not fit in what is left, the 429 or 503 goes back at once.
	ThrottleBudget = 10 * time.Minute
)

// throttleTransport retries a request that the registry answered with 429
// or 503, after the wait that Retry-After names (a number of seconds or an
// HTTP date) or, without the header, 2 s doubling on each retry. It wraps
// the whole transport, so every retry passes the host and connect checks
// again. Only requests that can be sent again are retried. Other status
// codes, authentication failures included, go back to the caller.
type throttleTransport struct {
	next   http.RoundTripper
	window *Window
}

func (t throttleTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rewindable := r.Body == nil || r.Body == http.NoBody || r.GetBody != nil
	for i := 0; ; i++ {
		resp, err := t.next.RoundTrip(r)
		if err != nil || !rewindable || i == ThrottleRetries ||
			(resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusServiceUnavailable) {
			return resp, err
		}
		d := min(retryAfter(resp.Header.Get("Retry-After"), time.Now(), time.Second<<(i+1)), MaxThrottleWait)
		if !t.window.spend(d) {
			return resp, nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if err := Wait(r.Context(), d); err != nil {
			return nil, err
		}
		if r.GetBody != nil {
			body, err := r.GetBody()
			if err != nil {
				return nil, err
			}
			c := *r
			c.Body = body
			r = &c
		}
	}
}

// retryAfter parses a Retry-After value; def applies when it is absent or
// invalid. A date in the past means no wait.
func retryAfter(v string, now time.Time, def time.Duration) time.Duration {
	v = strings.TrimSpace(v)
	if s, err := strconv.Atoi(v); err == nil && s >= 0 {
		if s > int(MaxThrottleWait/time.Second) {
			return MaxThrottleWait
		}
		return time.Duration(s) * time.Second
	}
	if at, err := http.ParseTime(v); err == nil {
		return max(at.Sub(now), 0)
	}
	return def
}
