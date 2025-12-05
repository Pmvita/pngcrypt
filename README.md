# PNG Crypt - PNG Encryption Tool

A lightweight C tool with a native GUI that encrypts PNG images into a custom `.imgc` format and decrypts them back to PNG using password-based XOR encryption.

## Features

- **Native Graphical User Interface**: 
  - macOS: Native Cocoa/AppKit interface with modern design
  - Linux: GTK3-based interface
  - Clean, intuitive UI with emoji icons
  - Show/hide password toggle
  - Real-time status feedback with color-coded messages
  - Progress indicators for file operations
- Encrypt PNG files to `.imgc` format
- Decrypt `.imgc` files back to PNG
- Password-protected encryption with salt-based key derivation
- Preserves original filename in encrypted header
- Select output directory (Downloads, Documents, etc.)
- Keyboard shortcuts (Enter key to process)

## Requirements

**macOS:**
- Xcode Command Line Tools (clang)
- No additional dependencies needed (uses native Cocoa)

**Linux:**
- GCC compiler
- GTK3 development libraries
- Standard C library

### Installing Dependencies

**macOS:**
No installation needed! The app uses native macOS frameworks.

**Linux (Ubuntu/Debian):**
```bash
sudo apt-get install libgtk-3-dev
```

**Linux (Fedora):**
```bash
sudo dnf install gtk3-devel
```

## Building

The Makefile automatically detects your platform and builds the appropriate version:

```bash
make
```

This will create the `pngcrypt` executable:
- **macOS**: Native Cocoa application (no dependencies)
- **Linux**: GTK3 application (requires GTK3 libraries)

To clean build artifacts:
```bash
make clean
```

## Usage

Simply run the application to launch the GUI:

```bash
./pngcrypt
```

The GUI provides:
- **Operation Selection**: Choose between Encrypt PNG or Decrypt .imgc with radio buttons
- **File Selection**: Browse and select PNG files (for encryption) or .imgc files (for decryption) with native file picker
- **Output Directory**: Choose where to save the encrypted/decrypted file (defaults to home directory)
- **Password Entry**: Enter your password securely with show/hide toggle button
- **Process Button**: Execute the encryption/decryption operation (press Enter key as shortcut)
- **Status Display**: Real-time feedback with color-coded messages (green for success, red for errors)
- **Progress Bar**: Visual feedback during file operations

## File Format

The `.imgc` format consists of:
- **Header**: Magic bytes ("IMGC"), version, filename length, salt
- **Filename**: Original filename (variable length)
- **Encrypted Data**: XOR-encrypted PNG data

## Security Notes

- Uses XOR cipher with password-derived key
- Salt-based key derivation prevents rainbow table attacks
- Password is never stored in the file
- For production use, consider using stronger encryption (AES-256)

## Project Structure

```
pngcrypt/
├── pngcrypt.c      # Main entry point
├── crypto.c        # Encryption/decryption logic
├── crypto.h        # Crypto function headers
├── gui_macos.m     # Native macOS Cocoa GUI (macOS only)
├── gui.c           # GTK3 GUI implementation (Linux only)
├── gui.h           # GUI function headers
├── Makefile        # Build configuration (auto-detects platform)
├── test.sh         # Automated test suite
├── test_crypto.c   # Test program for encryption/decryption functions
└── README.md       # This file
```

## Testing

A comprehensive test suite is included to verify all functionality:

```bash
./test.sh
```

The test suite verifies:
- ✅ Application builds successfully
- ✅ Encryption functionality
- ✅ Decryption functionality
- ✅ File format validation
- ✅ PNG integrity after decryption
- ✅ Security (wrong password handling)

All tests should pass before using the application in production.

## Troubleshooting

**macOS:**
- If you get "clang: command not found", install Xcode Command Line Tools:
  ```bash
  xcode-select --install
  ```
- If the GUI doesn't appear, make sure you're running from Terminal (not SSH session)

**Linux:**
- If GTK3 is not found, install the development packages as shown in Requirements
- Make sure `pkg-config` is installed: `sudo apt-get install pkg-config`

## License

This is a simple encryption tool for educational purposes.

