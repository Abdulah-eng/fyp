# ============================================================================
# Makefile - GNU Make build script for COM Proxy DLL
# ============================================================================
#
# Educational purpose: Understanding COM hijacking, DLL proxying,
# and Windows persistence mechanisms for security research.
#
# [WARNING] Use only in authorized environments for legitimate
# security auditing, penetration testing, or educational purposes.
# Unauthorized use may violate computer crime laws.
#
# Usage:
#   make              - Build both x86 and x64 versions (MinGW)
#   make x86          - Build 32-bit version only
#   make x64          - Build 64-bit version only
#   make clean        - Remove build artifacts
#   make debug        - Build with debug symbols and logging enabled
#   make release      - Build optimized release version
#
# Prerequisites:
#   - MinGW-w64 toolchain (i686-w64-mingw32-gcc, x86_64-w64-mingw32-gcc)
#   - Or cross-compilation setup on Linux
# ============================================================================

# Compiler configuration
CC_X86 = i686-w64-mingw32-gcc
CC_X64 = x86_64-w64-mingw32-gcc

# Output directory
OUTDIR = build

# Source files
SRC = proxy.c
DEF = proxy.def
HEADERS = proxy.h

# Output files
TARGET_X86 = $(OUTDIR)/proxy_x86.dll
TARGET_X64 = $(OUTDIR)/proxy_x64.dll

# Common compiler flags
CFLAGS_COMMON = -Wall -Wextra -Wno-unused-parameter
CFLAGS_COMMON += -DWIN32_LEAN_AND_MEAN -D_CRT_SECURE_NO_WARNINGS

# Debug flags
CFLAGS_DEBUG = $(CFLAGS_COMMON) -g -O0
CFLAGS_DEBUG += -DENABLE_LOGGING=1
CFLAGS_DEBUG += -DDEBUG=1

# Release flags
CFLAGS_RELEASE = $(CFLAGS_COMMON) -O2 -s
CFLAGS_RELEASE += -DENABLE_LOGGING=0
CFLAGS_RELEASE += -DNDEBUG

# Linker flags
LDFLAGS = -shared -static-libgcc
LDFLAGS += -luser32 -lshell32 -lshlwapi
LDFLAGS += -Wl,--kill-at

# Default target
.PHONY: all
all: dirs x86 x64 info

# Create output directory
.PHONY: dirs
dirs:
	@mkdir -p $(OUTDIR)

# Build 32-bit version
.PHONY: x86
x86: dirs
	@echo "[*] Building 32-bit proxy DLL..."
	$(CC_X86) $(CFLAGS_RELEASE) $(LDFLAGS) \
		-o $(TARGET_X86) $(SRC) $(DEF) $(LDFLAGS)
	@echo "[+] Built: $(TARGET_X86)"
	@ls -lh $(TARGET_X86) 2>/dev/null || true

# Build 64-bit version
.PHONY: x64
x64: dirs
	@echo "[*] Building 64-bit proxy DLL..."
	$(CC_X64) $(CFLAGS_RELEASE) $(LDFLAGS) \
		-o $(TARGET_X64) $(SRC) $(DEF) $(LDFLAGS)
	@echo "[+] Built: $(TARGET_X64)"
	@ls -lh $(TARGET_X64) 2>/dev/null || true

# Debug build (both architectures)
.PHONY: debug
debug: CFLAGS_RELEASE = $(CFLAGS_DEBUG)
debug: clean dirs x86 x64
	@echo "[+] Debug build complete"

# Release build (both architectures)
.PHONY: release
release: CFLAGS_RELEASE = $(CFLAGS_RELEASE)
release: clean dirs x86 x64
	@echo "[+] Release build complete"

# Custom payload builds
.PHONY: messagebox
messagebox: dirs
	@echo "[*] Building with MessageBox payload..."
	$(CC_X64) $(CFLAGS_RELEASE) \
		-DPAYLOAD_TYPE=0 \
		-DMESSAGEBOX_TITLE=\"\"\"COM Proxy Loaded\"\"\" \
		-DMESSAGEBOX_TEXT=\"\"\"Proxy DLL successfully loaded!\"\"\" \
		$(LDFLAGS) -o $(OUTDIR)/proxy_messagebox.dll $(SRC) $(DEF)
	@echo "[+] Built: $(OUTDIR)/proxy_messagebox.dll"

.PHONY: noplayload
noplayload: dirs
	@echo "[*] Building without payload (logging only)..."
	$(CC_X64) $(CFLAGS_RELEASE) \
		-DPAYLOAD_TYPE=2 \
		$(LDFLAGS) -o $(OUTDIR)/proxy_quiet.dll $(SRC) $(DEF)
	@echo "[+] Built: $(OUTDIR)/proxy_quiet.dll"

# Show information about built DLLs
.PHONY: info
info:
	@echo ""
	@echo "=== Build Information ==="
	@echo "Output directory: $(OUTDIR)"
	@if [ -f $(TARGET_X86) ]; then \
		echo "32-bit DLL: $(TARGET_X86)"; \
		file $(TARGET_X86) 2>/dev/null || true; \
	fi
	@if [ -f $(TARGET_X64) ]; then \
		echo "64-bit DLL: $(TARGET_X64)"; \
		file $(TARGET_X64) 2>/dev/null || true; \
	fi
	@echo ""

# Clean build artifacts
.PHONY: clean
clean:
	@echo "[*] Cleaning build artifacts..."
	rm -rf $(OUTDIR)
	rm -f *.dll *.lib *.exp *.obj
	@echo "[+] Clean complete"

# Show help
.PHONY: help
help:
	@echo "COM Proxy DLL Build System"
	@echo ""
	@echo "Usage:"
	@echo "  make          - Build both x86 and x64 versions"
	@echo "  make x86      - Build 32-bit version only"
	@echo "  make x64      - Build 64-bit version only"
	@echo "  make debug    - Build with debug symbols and logging"
	@echo "  make release  - Build optimized release version"
	@echo "  make messagebox - Build with MessageBox payload"
	@echo "  make noplayload - Build without payload"
	@echo "  make clean    - Remove build artifacts"
	@echo "  make info     - Show build information"
	@echo ""
	@echo "Configuration (via make variables or #defines):"
	@echo "  PAYLOAD_TYPE=0  - MessageBox (default)"
	@echo "  PAYLOAD_TYPE=1  - Reverse shell stub"
	@echo "  PAYLOAD_TYPE=2  - No payload (logging only)"
	@echo "  LEGIT_DLL_PATH  - Path to legitimate DLL"
	@echo "  ENABLE_LOGGING  - Enable/disable logging (0 or 1)"
	@echo ""

# Install dependencies hint
.PHONY: deps
deps:
	@echo "Required packages (Debian/Ubuntu):"
	@echo "  sudo apt-get install mingw-w64 binutils"
	@echo ""
	@echo "Required packages (Fedora/RHEL):"
	@echo "  sudo dnf install mingw32-gcc mingw64-gcc"
	@echo ""
	@echo "Required packages (Arch Linux):"
	@echo "  sudo pacman -S mingw-w64-gcc"
	@echo ""
