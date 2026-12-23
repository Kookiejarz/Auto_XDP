CLANG ?= clang
ARCH  := $(shell uname -m)

ifeq ($(ARCH),x86_64)
    ASM_INC    := /usr/include/x86_64-linux-gnu
    ARCH_FLAGS := -D__TARGET_ARCH_x86 -D__x86_64__
else ifneq (,$(filter $(ARCH),aarch64 arm64))
    ASM_INC    := /usr/include/aarch64-linux-gnu
    ARCH_FLAGS := -D__TARGET_ARCH_arm64 -D__aarch64__
else
    ASM_INC    := /usr/include
    ARCH_FLAGS :=
endif

CFLAGS := -O3 -g -target bpf -mcpu=v3 -fno-stack-protector \
          -Wall -Wno-unused-value \
           -I. -I../bpf/include -I/usr/include -I$(ASM_INC) -I/usr/include/bpf \
          $(ARCH_FLAGS)

ifeq ($(AUTO_XDP_MMAP_ARRAYS),1)
    CFLAGS += -DAUTO_XDP_MMAP_ARRAYS=1
endif

SRCS := $(wildcard *_handler.c)
OBJS := $(SRCS:.c=.o)

.PHONY: all clean

all: $(OBJS)

%.o: %.c xdp_slot_ctx.h xdp_profile_ctx.h tc_handler_ctx.h handler_state.h ../bpf/include/map_sizes.h \
     ../bpf/include/common.h ../bpf/include/counters.h ../bpf/include/telemetry.h
	$(CLANG) $(CFLAGS) -c $< -o $@

minecraft_handler.o: ../bpf/include/counters.h ../bpf/include/flow_keys.h \
                     ../bpf/include/keys.h ../bpf/include/rate_limit.h ../bpf/include/syn_maps.h \
                     ../bpf/include/syncookie_feedback.h \
                     ../bpf/include/linux_conntrack.h ../bpf/include/syncookie_dispatch.h minecraft_state.h

icmp_handler.o: ../bpf/include/icmp_ct_tuple.h

clean:
	rm -f $(OBJS)
