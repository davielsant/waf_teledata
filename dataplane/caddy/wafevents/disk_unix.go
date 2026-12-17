//go:build unix

package wafevents

import "syscall"

// diskHasRoom reports whether the spool's file system keeps MinFreeBytes and 5 % free. An error
// reading it does not stop the spool (the size bound still applies).
func diskHasRoom(dir string) bool {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return true
	}
	free := st.Bavail * uint64(st.Bsize)
	total := st.Blocks * uint64(st.Bsize)
	return free >= MinFreeBytes && (total == 0 || free*20 >= total)
}
