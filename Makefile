TARGET = pngcrypt
UNAME_S := $(shell uname -s)

# macOS - Use native Cocoa
ifeq ($(UNAME_S),Darwin)
    CC = clang
    CFLAGS = -Wall -Wextra -std=c11 -O2
    FRAMEWORKS = -framework Cocoa -framework UniformTypeIdentifiers
    LIBS = $(FRAMEWORKS)
    OBJECTS = pngcrypt.o crypto.o gui_macos.o
else
# Linux/Other - Use GTK3
    CC = gcc
    CFLAGS = -Wall -Wextra -std=c11 -O2
    LIBS = 
    OBJECTS = pngcrypt.o crypto.o gui.o
    
    # Check for pkg-config and GTK3
    PKG_CONFIG := $(shell which pkg-config 2>/dev/null)
    ifdef PKG_CONFIG
        GTK3_CFLAGS := $(shell pkg-config --cflags gtk+-3.0 2>/dev/null)
        GTK3_LIBS := $(shell pkg-config --libs gtk+-3.0 2>/dev/null)
        ifdef GTK3_CFLAGS
            CFLAGS += $(GTK3_CFLAGS)
            LIBS += $(GTK3_LIBS)
        else
            $(warning GTK3 not found. Please install GTK3 development libraries.)
            $(warning Linux: sudo apt-get install libgtk-3-dev)
        endif
    else
        $(warning pkg-config not found. Please install pkg-config and GTK3.)
    endif
endif

# Default target
all: $(TARGET)

# Build the executable
$(TARGET): $(OBJECTS)
ifeq ($(UNAME_S),Darwin)
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJECTS) $(LIBS)
else
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJECTS) $(LIBS)
endif

# Compile rules
ifeq ($(UNAME_S),Darwin)
    # macOS: Compile Objective-C file
    gui_macos.o: gui_macos.m
		$(CC) $(CFLAGS) -c $< -o $@
    
    # macOS: Compile C files
    pngcrypt.o: pngcrypt.c
		$(CC) $(CFLAGS) -c $< -o $@
    
    crypto.o: crypto.c crypto.h
		$(CC) $(CFLAGS) -c crypto.c -o $@
else
    # Linux: Compile C files (pattern rule)
    %.o: %.c
		$(CC) $(CFLAGS) -c $< -o $@
endif

# Clean build artifacts
clean:
	rm -f *.o $(TARGET) gui_macos.o

# Install (optional - copies to /usr/local/bin)
install: $(TARGET)
	cp $(TARGET) /usr/local/bin/

# Uninstall
uninstall:
	rm -f /usr/local/bin/$(TARGET)

.PHONY: all clean install uninstall
