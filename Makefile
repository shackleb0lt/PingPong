ARCH ?= x86

all: icmp

vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

icmp.bpf.o: icmp.bpf.c vmlinux.h
	clang -g -O2 -Wall -Wextra -target bpf -D__TARGET_ARCH_$(ARCH) -c icmp.bpf.c -o $@

icmp.skel.h: icmp.bpf.o
	bpftool gen skeleton $< > $@

icmp: icmp.c icmp.skel.h
	clang -O2 -Wall -Wextra $< -lbpf -lelf -lz -o $@

clean:
	rm -f icmp.bpf.o icmp.skel.h icmp
