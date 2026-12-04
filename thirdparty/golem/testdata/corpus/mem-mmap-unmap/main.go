package mmapunmap

import "syscall"

// The mapping is read after Munmap released it, which is the MMAP-001
// use-after-unmap.
func useAfter(fd int) {
	m, err := syscall.Mmap(fd, 0, 4096, syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return
	}
	syscall.Munmap(m)
	_ = m[0] // golem:want finding rule=GOLEM-MS-MMAP-001 cwe=416
}

// Handing the unmapped mapping to another call is the same defect.
func passAfter(fd int) {
	m, err := syscall.Mmap(fd, 0, 4096, syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return
	}
	syscall.Munmap(m)
	sink(m) // golem:want finding rule=GOLEM-MS-MMAP-001 cwe=416
}

func sink(m []byte) {
	_ = m
}

// The read happens before the release, which is the correct order.
func before(fd int) {
	m, err := syscall.Mmap(fd, 0, 4096, syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return
	}
	_ = m[0]
	syscall.Munmap(m) // golem:want-not finding rule=GOLEM-MS-MMAP-001
}
