# mkhostpkg: the host's update package, made on the head unit.
#   make          build/mkhostpkg for this Mac
#   make qnx      build/qnx/mkhostpkg for the head unit (QNX 6.5 x86), with Zig; build_qnx.sh
#   make test     all tests (about 4 minutes); no network. QEMU's part needs qemu-system-i386 and `make qnx`
B := build
SRC := mkhostpkg.c inflate.c sha256.c
HEAD := sys.h inflate.h sha256.h
WARN := -std=c99 -pedantic -Wall -Wextra -Werror -Wshadow -Wconversion
SAN := -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined
all: $(B)/mkhostpkg
$(B):
	mkdir -p $(B)
$(B)/mkhostpkg: $(SRC) $(HEAD) | $(B)
	$(CC) $(WARN) -O2 $(SRC) -o $@
$(B)/mkhostpkg-san: $(SRC) $(HEAD) | $(B)
	$(CC) $(WARN) $(SAN) $(SRC) -o $@
$(B)/fuzz_inflate: tests/fuzz_inflate.c inflate.c inflate.h | $(B)
	$(CC) $(WARN) $(SAN) -I. tests/fuzz_inflate.c inflate.c -lz -o $@
qnx: $(B)/qnx/mkhostpkg
$(B)/qnx/mkhostpkg: $(SRC) $(HEAD) build_qnx.sh | $(B)
	sh build_qnx.sh
test: $(B)/mkhostpkg $(B)/mkhostpkg-san $(B)/fuzz_inflate qnx
	$(B)/fuzz_inflate 100000
	python3 -I tests/test_zip.py
	python3 -I tests/test_mkhostpkg.py
	sh tests/i386/run.sh
clean:
	rm -rf $(B)
.PHONY: all qnx test clean
