//go:build !unix

package wafevents

// diskHasRoom is not measured outside Unix (the product runs on Linux); the size bound applies.
func diskHasRoom(string) bool { return true }
