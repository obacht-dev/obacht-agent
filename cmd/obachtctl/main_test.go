package main

import "testing"

func TestParseInstanceUpdatePolicyArgs(t *testing.T) {
	good := []struct {
		args      []string
		id, value string
	}{
		{[]string{"--id", "memos-1", "--auto-update", "off"}, "memos-1", "off"},
		{[]string{"--id=memos-1", "--auto-update=inherit"}, "memos-1", "inherit"},
		{[]string{"-auto-update", "off", "-id", "x"}, "x", "off"},
	}
	for _, c := range good {
		id, v, err := parseInstanceUpdatePolicyArgs(c.args)
		if err != nil || id != c.id || v != c.value {
			t.Errorf("%v: %q %q %v", c.args, id, v, err)
		}
	}
	for _, args := range [][]string{
		nil,
		{"--id", "memos-1"},
		{"--auto-update", "off"},
		{"--id", "memos-1", "--auto-update", "auto"},
		{"--id", "memos-1", "--auto-update", "on"},
		{"--id", "memos-1", "--auto-update", ""},
		{"--id", "memos-1", "--auto-update", "off", "extra"},
		{"--id", "../system", "--auto-update", "off"},
		{"--id", "a?b", "--auto-update", "off"},
		{"--id", "memos-1", "--auto-update", "off", "--templates", "auto"},
	} {
		if id, v, err := parseInstanceUpdatePolicyArgs(args); err == nil {
			t.Errorf("%v accepted: %q %q", args, id, v)
		}
	}
}
