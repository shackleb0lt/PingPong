all: icmp.bpf.c icmp.c
	clang -g -O2 -Wall -Wextra -target bpf -D__TARGET_ARCH_x86 -c icmp.bpf.c -o icmp.bpf.o
	bpftool gen skeleton icmp.bpf.o > icmp.skel.h
	clang -O2 -Wall -Wextra icmp.c -lbpf -lelf -lz -o icmp

clean:
	rm icmp.bpf.o icmp.skel.h icmp

