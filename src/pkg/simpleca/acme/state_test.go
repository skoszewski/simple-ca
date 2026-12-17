// MIT License
//
// Copyright (c) 2026 Slawomir Koszewski
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package acme

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestSharedState checks that two servers on one CA directory keep the orders of each other.
func TestSharedState(t *testing.T) {
	dir := t.TempDir()
	first, second := NewServer(), NewServer()
	expires := time.Now().Add(time.Hour)
	for i, s := range []*Server{first, second, first} {
		st, unlock, err := s.state(dir)
		if err != nil {
			t.Fatal(err)
		}
		st.Orders[[]string{"a", "b", "c"}[i]] = &acmeOrder{Status: "pending", Expires: expires}
		err = s.save(st)
		unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	st, unlock, err := second.state(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if got := slices.Sorted(maps.Keys(st.Orders)); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Errorf("the orders %v, want a, b and c", got)
	}
}

// TestOldState checks that an acme.json with the accounts or the certificates of an earlier
// version is refused.
func TestOldState(t *testing.T) {
	for _, content := range []string{`{"accounts": {}, "orders": {}, "authzs": {}}`, `{"orders": {}, "authzs": {}, "certs": {}}`} {
		if _, err := parseState([]byte(content), "acme.json"); err == nil || !strings.Contains(err.Error(), "migrations/1.42.0/apply_migration.py") {
			t.Errorf("parseState of %s: %v, want a refusal naming the migration", content, err)
		}
	}
}
