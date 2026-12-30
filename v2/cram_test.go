// Copyright 2026 The imapclient Authors. All rights reserved.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package imapclient

import "testing"

func TestCramAuthNext(t *testing.T) {
	c := CramAuth("alice", "secret")
	secret, err := c.Next([]byte("<1896.697170952@postoffice.example.net>"))
	t.Log(string(secret))
	if err != nil {
		t.Fatal(err)
	}
}
