//go:build unix

package find

import "syscall"

const noFollow = syscall.O_NOFOLLOW
