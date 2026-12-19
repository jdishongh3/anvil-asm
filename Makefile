AS      := as
LD      := ld
STRIP   := strip
ASFLAGS := --64
LDFLAGS := -static -nostdlib --gc-sections --build-id=none -z noexecstack

SRCS := \
	src/sys.s \
	src/sandbox_mem.s \
	src/fault.s \
	src/verify.s \
	src/codescan.s \
	src/jit.s \
	src/seccomp.s \
	src/chaos.s \
	src/main.s

OBJS := $(patsubst src/%.s,build/%.o,$(SRCS))

.PHONY: all clean test chaos bench compile verify-elf

all: anvil

build:
	mkdir -p build

build/%.o: src/%.s | build
	$(AS) $(ASFLAGS) -o $@ $<

anvil: $(OBJS)
	$(LD) $(LDFLAGS) -o $@ $(OBJS)
	$(STRIP) --strip-all $@
	@ls -lh $@

test: anvil
	./anvil selftest

chaos: anvil
	./anvil chaos

bench: anvil
	./anvil bench

compile: anvil
	./anvil compile

verify-elf: anvil
	@echo "==> Auditing static x86-64 ELF posture (0 libc, NX stack, 0 RWX segments)..."
	@readelf -d anvil | grep -q "There is no dynamic section" && echo "PASS: Zero dynamic dependencies (0 libc)"
	@readelf -lW anvil | grep "GNU_STACK" | grep -qv "RWE" && echo "PASS: Non-executable stack (NX)"
	@! readelf -lW anvil | grep -q "RWE" && echo "PASS: Zero RWX ELF program headers (strict W^X)"
	@./anvil wx-audit

clean:
	rm -rf build anvil
