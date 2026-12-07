package netstack

// hasAncestorPID walks up to 4 process-parent hops from pid checking whether
// target appears as pid itself or an ancestor. Checks cur == target before the
// init (PID 1) stop condition so launchers running as container PID 1 still
// authenticate their QEMU child/grandchild processes.
func hasAncestorPID(pid, target int, parentOf func(int) (int, bool)) bool {
	if pid <= 0 || target <= 0 {
		return false
	}
	cur := pid
	for depth := 0; depth < 4 && cur > 0; depth++ {
		if cur == target {
			return true
		}
		if cur == 1 {
			return false
		}
		ppid, ok := parentOf(cur)
		if !ok || ppid == cur || ppid <= 0 {
			return false
		}
		cur = ppid
	}
	return cur == target
}
