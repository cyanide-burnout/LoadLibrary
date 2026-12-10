# The loader is two files to compile into a project: Loader/LoadLibrary.c and Loader/Kernel32.c (or a provider of
# its own). Kernel32.c registers itself in a constructor and nothing refers to it, so link its object directly:
# from a static archive the linker would drop it. Loader/Exception.c (structured exceptions of Windows x64) is an
# optional provider, linked the same way

CC     ?= cc
CFLAGS ?= -O2 -g

override CFLAGS += -std=gnu99 -Wall -fPIC -ILoader

OBJECTS = Loader/LoadLibrary.o Loader/Kernel32.o
BRIDGES = Loader/FrameBridge.o Loader/SymbolBridge.o
PLUGINS = Loader/Exception.o
TOOLS   = Tools/loadlibrary-check Examples/call
TESTS   = Tests/loadlibrary-test Tests/kernel32-test Tests/exception-test Tests/framebridge-test Tests/framebridge-baseline Tests/symbolbridge-test Tests/symbolbridge-names
DLLS    = Tests/DLL

# FrameBridge.o (unwinding) and SymbolBridge.o (names for dladdr) are optional, linked like Kernel32.o. FrameBridge
# feeds libunwind too when the system has its headers; then its test is also built against libunwind

HASH      := \#
LIBUNWIND := $(shell printf '$(HASH)include <libunwind-dynamic.h>\n' | $(CC) -E -x c - >/dev/null 2>&1 && echo yes)
TESTS     += $(if $(LIBUNWIND),Tests/framebridge-libunwind)

all: $(OBJECTS) $(BRIDGES) $(PLUGINS) $(TOOLS)

Loader/%.o: Loader/%.c Loader/LoadLibrary.h
	$(CC) $(CFLAGS) -c $< -o $@

Tools/loadlibrary-check: Tools/LibraryCheck.c $(OBJECTS)
	$(CC) $(CFLAGS) $^ -lpthread -o $@

Examples/call: Examples/Call.c $(OBJECTS)
	$(CC) $(CFLAGS) $^ -lpthread -o $@

Tests/loadlibrary-test: Tests/LoadLibraryTest.c $(OBJECTS)
	$(CC) $(CFLAGS) $^ -lpthread -o $@

Tests/kernel32-test: Tests/Kernel32Test.c $(OBJECTS)
	$(CC) $(CFLAGS) $^ -lpthread -o $@

Tests/exception-test: Tests/ExceptionTest.c $(OBJECTS) Loader/Exception.o
	$(CC) $(CFLAGS) $^ -lpthread -o $@

Tests/framebridge-test: Tests/FrameBridgeTest.c $(OBJECTS) Loader/FrameBridge.o
	$(CC) $(CFLAGS) -rdynamic $^ -ldl -lpthread -o $@

Tests/framebridge-baseline: Tests/FrameBridgeTest.c $(OBJECTS)
	$(CC) $(CFLAGS) -rdynamic -DBASELINE $^ -ldl -lpthread -o $@

Tests/framebridge-libunwind: Tests/FrameBridgeTest.c $(OBJECTS) Loader/FrameBridge.o
	$(CC) $(CFLAGS) -rdynamic -DWITH_LIBUNWIND $^ -lunwind -ldl -lpthread -o $@

Tests/symbolbridge-test: Tests/SymbolBridgeTest.c $(OBJECTS) $(BRIDGES)
	$(CC) $(CFLAGS) -rdynamic $^ -ldl -lpthread -o $@

Tests/symbolbridge-names: Tests/SymbolBridgeTest.c $(OBJECTS) Loader/SymbolBridge.o
	$(CC) $(CFLAGS) -rdynamic -DNAMES_ONLY $^ -ldl -lpthread -o $@

# Exception.c against Wine (not part of check): WineOracle.c built for Linux and with mingw as TEST.dll, a DLL of
# clang with __try/__except/__finally when clang is there, the DLL of C++ exceptions by g++ of mingw when it is there
# and by clang-cl with the static CRT of MSVC when XWIN names the output of xwin splat (the CRT and SDK of Microsoft),
# the protocols compared by WineOracle.py. Only the modes built here run, the verdict names the skipped ones;
# REQUIRE lists the optional modes that must run (REQUIRE="clang mingw msvc"), a skipped one fails

MINGW       ?= x86_64-w64-mingw32-gcc
MINGWXX     ?= x86_64-w64-mingw32-g++
CLANG       ?= clang
CLANGCL     ?= clang-cl
XWIN        ?=
WINE_ORACLE  = Tests/Wine
WINE_SEH    := $(if $(shell command -v $(CLANG) 2>/dev/null),$(WINE_ORACLE)/SEH.dll)
WINE_MINGW  := $(if $(shell command -v $(MINGWXX) 2>/dev/null),$(WINE_ORACLE)/MinGW.dll)
WINE_MSVC   := $(if $(XWIN),$(WINE_ORACLE)/MSVC.dll)
WINE_MODES  := $(if $(WINE_SEH),clang) $(if $(WINE_MINGW),mingw) $(if $(WINE_MSVC),msvc)
REQUIRE     ?=

Tests/wine-oracle: Tests/WineOracle.c $(OBJECTS) Loader/Exception.o
	$(CC) $(CFLAGS) $^ -lpthread -o $@

$(WINE_ORACLE)/TEST.dll: Tests/WineOracle.c Tests/WineGuard.S
	@mkdir -p $(WINE_ORACLE)
	$(MINGW) -O2 -Wall -DORACLE_WINDOWS -D__USE_MINGW_ANSI_STDIO=1 -shared -static-libgcc $^ -o $@

$(WINE_ORACLE)/runner.exe: Tests/WineRunner.c
	@mkdir -p $(WINE_ORACLE)
	$(MINGW) -O2 -Wall $< -o $@

$(WINE_ORACLE)/SEH.dll: Tests/WineSEH.c
	@mkdir -p $(WINE_ORACLE)
	$(CLANG) --target=x86_64-w64-windows-gnu -fms-extensions -O2 -Wall -c $< -o $(WINE_ORACLE)/SEH.o
	$(MINGW) -shared -nostdlib $(WINE_ORACLE)/SEH.o -Wl,-e,DllMain -lkernel32 -lntdll -o $@

$(WINE_ORACLE)/MinGW.dll: Tests/WineCxx.cpp
	@mkdir -p $(WINE_ORACLE)
	$(MINGWXX) -O2 -Wall -shared -static-libgcc -static-libstdc++ $< -o $@

$(WINE_ORACLE)/MSVC.dll: Tests/WineCxx.cpp
	@mkdir -p $(WINE_ORACLE)
	$(CLANGCL) --target=x86_64-pc-windows-msvc -fuse-ld=lld /nologo /O2 /W3 /MT /EHsc /LD \
	  /imsvc $(XWIN)/crt/include /imsvc $(XWIN)/sdk/include/ucrt /imsvc $(XWIN)/sdk/include/um \
	  /imsvc $(XWIN)/sdk/include/shared /Fo$(WINE_ORACLE)/MSVC.obj /Fe$@ $< \
	  /link /libpath:$(XWIN)/crt/lib/x86_64 /libpath:$(XWIN)/sdk/lib/um/x86_64 /libpath:$(XWIN)/sdk/lib/ucrt/x86_64

wine-oracle: Tests/wine-oracle $(WINE_ORACLE)/TEST.dll $(WINE_ORACLE)/runner.exe $(WINE_SEH) $(WINE_MINGW) $(WINE_MSVC)
	python3 Tests/LoadLibraryTest.py $(WINE_ORACLE)
	BUILT_MODES="$(strip $(WINE_MODES))" REQUIRED_MODES="$(REQUIRE)" python3 Tests/WineOracle.py $(WINE_ORACLE) Tests/wine-oracle

# Test DLLs are generated, no Windows toolchain is needed

check: all $(TESTS)
	python3 Tests/LoadLibraryTest.py $(DLLS)
	Tests/kernel32-test
	Tests/loadlibrary-test $(DLLS)
	Tests/exception-test $(DLLS)
	test "$$(Examples/call $(DLLS)/B.dll Add 2 3)" = 5
	Tools/loadlibrary-check $(DLLS)/A.dll
	! Tools/loadlibrary-check --attach $(DLLS)/V.dll
	python3 Tools/LibraryCheck.py $(DLLS)/A.dll Twice Missing
	Tools/loadlibrary-check $(DLLS)/C.dll | grep -q '^  Kernel32.c  *not needed'
	Tools/loadlibrary-check $(DLLS)/A.dll | grep -q '^  Kernel32.c  *needed: 2 imports'
	Tools/loadlibrary-check $(DLLS)/U.dll | grep -q '^  PrepareLibraryThread()  *needed: static TLS, reads of the TEB through gs: (ThreadLocalStoragePointer)'
	Tools/loadlibrary-check $(DLLS)/Y.dll | grep -q '^  Exception.c  *needed: KERNEL32.dll!RaiseException raises'
	Tools/loadlibrary-check $(DLLS)/Y.dll | grep -q '__except of 2 functions only with it'
	python3 Tools/LibraryCheck.py $(DLLS)/Y.dll Guarded Nested | grep -q '^  Guarded: nothing beyond LoadLibrary.c; if faults have to reach __except in Guarded: Exception.c'
	python3 Tools/LibraryCheck.py $(DLLS)/Y.dll Guarded Nested | grep -q '^  Nested: Exception.c (raises: RaiseException)$$'
	Tests/framebridge-baseline $(DLLS)
	Tests/framebridge-test $(DLLS)
	$(if $(LIBUNWIND),Tests/framebridge-libunwind $(DLLS))
	Tests/symbolbridge-test $(DLLS)
	Tests/symbolbridge-names $(DLLS)

clean:
	rm -f $(OBJECTS) $(BRIDGES) $(PLUGINS) $(TOOLS) $(TESTS) Tests/framebridge-libunwind
	rm -f $(DLLS)/*.dll
	-rmdir $(DLLS)
	rm -f Tests/wine-oracle
	rm -rf $(WINE_ORACLE)

.PHONY: all check clean wine-oracle
