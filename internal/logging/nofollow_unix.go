//go:build unix

package logging

import "syscall"

// A named pipe substituted during external rotation must not block open
// before the regular-file check. O_NONBLOCK has no effect on regular files.
const logOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
