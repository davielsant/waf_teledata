//go:build !ruleprof

package main

import "errors"

const ruleProfAvailable = false

func resetRuleProfile() {}

func dumpRuleProfile(string, int) error {
	return errors.New("built without the ruleprof tag (see ruleprof/patch.sh)")
}
