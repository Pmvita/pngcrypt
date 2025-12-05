#import <Cocoa/Cocoa.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define MAGIC "IMGC"
#define VERSION 1
#define MAX_FILENAME_LEN 256

typedef struct {
    char magic[4];
    uint8_t version;
    uint16_t filename_len;
    uint8_t salt[SALT_SIZE];
} imgc_header_t;

// Encryption/decryption functions (same as in gui.c)
int encrypt_file(const char *input_path, const char *output_path, const char *password) {
    FILE *input = fopen(input_path, "rb");
    if (!input) return 1;
    
    fseek(input, 0, SEEK_END);
    long file_size = ftell(input);
    fseek(input, 0, SEEK_SET);
    
    if (file_size <= 0) {
        fclose(input);
        return 1;
    }
    
    uint8_t *file_data = (uint8_t *)malloc(file_size);
    if (fread(file_data, 1, file_size, input) != (size_t)file_size) {
        free(file_data);
        fclose(input);
        return 1;
    }
    fclose(input);
    
    const char *filename = strrchr(input_path, '/');
    if (!filename) filename = input_path;
    else filename++;
    
    size_t filename_len = strlen(filename);
    if (filename_len > MAX_FILENAME_LEN) filename_len = MAX_FILENAME_LEN;
    
    uint8_t salt[SALT_SIZE];
    generate_salt(salt);
    
    uint8_t key[KEY_SIZE];
    derive_key(password, salt, key);
    
    uint8_t *encrypted_data = (uint8_t *)malloc(file_size);
    xor_crypt(file_data, file_size, key, KEY_SIZE, encrypted_data);
    
    FILE *output = fopen(output_path, "wb");
    if (!output) {
        free(file_data);
        free(encrypted_data);
        return 1;
    }
    
    imgc_header_t header;
    memcpy(header.magic, MAGIC, 4);
    header.version = VERSION;
    header.filename_len = (uint16_t)filename_len;
    memcpy(header.salt, salt, SALT_SIZE);
    
    if (fwrite(&header, sizeof(imgc_header_t), 1, output) != 1 ||
        fwrite(filename, 1, filename_len, output) != filename_len ||
        fwrite(encrypted_data, 1, file_size, output) != (size_t)file_size) {
        fclose(output);
        free(file_data);
        free(encrypted_data);
        return 1;
    }
    
    fclose(output);
    free(file_data);
    free(encrypted_data);
    return 0;
}

int decrypt_file(const char *input_path, const char *output_path, const char *password) {
    FILE *input = fopen(input_path, "rb");
    if (!input) return 1;
    
    imgc_header_t header;
    if (fread(&header, sizeof(imgc_header_t), 1, input) != 1) {
        fclose(input);
        return 1;
    }
    
    if (memcmp(header.magic, MAGIC, 4) != 0) {
        fclose(input);
        return 1;
    }
    
    char filename[MAX_FILENAME_LEN + 1];
    if (header.filename_len > MAX_FILENAME_LEN) {
        fclose(input);
        return 1;
    }
    
    if (fread(filename, 1, header.filename_len, input) != header.filename_len) {
        fclose(input);
        return 1;
    }
    filename[header.filename_len] = '\0';
    
    fseek(input, 0, SEEK_END);
    long total_size = ftell(input);
    fseek(input, sizeof(imgc_header_t) + header.filename_len, SEEK_SET);
    long data_size = total_size - ftell(input);
    
    if (data_size <= 0) {
        fclose(input);
        return 1;
    }
    
    uint8_t *encrypted_data = (uint8_t *)malloc(data_size);
    if (fread(encrypted_data, 1, data_size, input) != (size_t)data_size) {
        free(encrypted_data);
        fclose(input);
        return 1;
    }
    fclose(input);
    
    uint8_t key[KEY_SIZE];
    derive_key(password, header.salt, key);
    
    uint8_t *decrypted_data = (uint8_t *)malloc(data_size);
    xor_crypt(encrypted_data, data_size, key, KEY_SIZE, decrypted_data);
    
    FILE *output = fopen(output_path, "wb");
    if (!output) {
        free(encrypted_data);
        free(decrypted_data);
        return 1;
    }
    
    if (fwrite(decrypted_data, 1, data_size, output) != (size_t)data_size) {
        fclose(output);
        free(encrypted_data);
        free(decrypted_data);
        return 1;
    }
    
    fclose(output);
    free(encrypted_data);
    free(decrypted_data);
    return 0;
}

@interface AppDelegate : NSObject <NSApplicationDelegate>
@property (strong) NSWindow *window;
@property (strong) NSButton *encryptRadio;
@property (strong) NSButton *decryptRadio;
@property (strong) NSButton *fileButton;
@property (strong) NSTextField *fileLabel;
@property (strong) NSButton *outputButton;
@property (strong) NSTextField *outputLabel;
@property (strong) NSTextField *passwordField;
@property (strong) NSButton *showPasswordButton;
@property (assign) BOOL isPasswordSecure;
@property (strong) NSButton *processButton;
@property (strong) NSTextField *statusLabel;
@property (strong) NSProgressIndicator *progressBar;
@property (strong) NSString *selectedFile;
@property (strong) NSString *outputDirectory;
@end

@implementation AppDelegate

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    // Create window with better size
    NSRect frame = NSMakeRect(0, 0, 550, 520);
    self.window = [[NSWindow alloc] initWithContentRect:frame
                                               styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable
                                                 backing:NSBackingStoreBuffered
                                                   defer:NO];
    [self.window setTitle:@"PNG Crypt - Image Encryption Tool"];
    [self.window center];
    [self.window setMinSize:NSMakeSize(500, 450)];
    
    NSView *contentView = self.window.contentView;
    [contentView setWantsLayer:YES];
    contentView.layer.backgroundColor = [[NSColor controlBackgroundColor] CGColor];
    
    // Create main container with better spacing
    NSStackView *stackView = [[NSStackView alloc] initWithFrame:frame];
    stackView.orientation = NSUserInterfaceLayoutOrientationVertical;
    stackView.spacing = 18;
    stackView.edgeInsets = NSEdgeInsetsMake(25, 25, 25, 25);
    stackView.distribution = NSStackViewDistributionFill;
    [contentView addSubview:stackView];
    
    // Title with better styling
    NSTextField *title = [[NSTextField alloc] init];
    title.stringValue = @"PNG Crypt";
    title.font = [NSFont boldSystemFontOfSize:22];
    title.bezeled = NO;
    title.drawsBackground = NO;
    title.editable = NO;
    title.alignment = NSTextAlignmentCenter;
    [stackView addView:title inGravity:NSStackViewGravityTop];
    
    // Subtitle
    NSTextField *subtitle = [[NSTextField alloc] init];
    subtitle.stringValue = @"Encrypt and decrypt PNG images securely";
    subtitle.font = [NSFont systemFontOfSize:12];
    subtitle.textColor = [NSColor secondaryLabelColor];
    subtitle.bezeled = NO;
    subtitle.drawsBackground = NO;
    subtitle.editable = NO;
    subtitle.alignment = NSTextAlignmentCenter;
    [stackView addView:subtitle inGravity:NSStackViewGravityTop];
    
    // Operation selection with better styling
    NSBox *opBox = [[NSBox alloc] init];
    opBox.title = @"Operation Mode";
    opBox.boxType = NSBoxPrimary;
    opBox.cornerRadius = 5.0;
    NSStackView *opStack = [[NSStackView alloc] init];
    opStack.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    opStack.spacing = 15;
    opStack.edgeInsets = NSEdgeInsetsMake(10, 10, 10, 10);
    
    self.encryptRadio = [[NSButton alloc] init];
    [self.encryptRadio setButtonType:NSButtonTypeRadio];
    [self.encryptRadio setTitle:@"Encrypt PNG"];
    [self.encryptRadio setState:NSControlStateValueOn];
    [self.encryptRadio setTarget:self];
    [self.encryptRadio setAction:@selector(operationChanged:)];
    [opStack addView:self.encryptRadio inGravity:NSStackViewGravityLeading];
    
    self.decryptRadio = [[NSButton alloc] init];
    [self.decryptRadio setButtonType:NSButtonTypeRadio];
    [self.decryptRadio setTitle:@"Decrypt .imgc"];
    [self.decryptRadio setTarget:self];
    [self.decryptRadio setAction:@selector(operationChanged:)];
    [opStack addView:self.decryptRadio inGravity:NSStackViewGravityLeading];
    
    opBox.contentView = opStack;
    [stackView addView:opBox inGravity:NSStackViewGravityTop];
    
    // File selection
    NSBox *fileBox = [[NSBox alloc] init];
    fileBox.title = @"Input File";
    NSStackView *fileStack = [[NSStackView alloc] init];
    fileStack.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    fileStack.spacing = 10;
    
    self.fileButton = [[NSButton alloc] init];
    [self.fileButton setTitle:@"Select File"];
    [self.fileButton setButtonType:NSButtonTypeMomentaryPushIn];
    [self.fileButton setBezelStyle:NSBezelStyleRounded];
    [self.fileButton setTarget:self];
    [self.fileButton setAction:@selector(selectFile:)];
    [fileStack addView:self.fileButton inGravity:NSStackViewGravityLeading];
    
    self.fileLabel = [[NSTextField alloc] init];
    self.fileLabel.stringValue = @"No file selected";
    self.fileLabel.editable = NO;
    self.fileLabel.bezeled = NO;
    self.fileLabel.drawsBackground = NO;
    self.fileLabel.font = [NSFont systemFontOfSize:11];
    self.fileLabel.textColor = [NSColor secondaryLabelColor];
    [fileStack addView:self.fileLabel inGravity:NSStackViewGravityLeading];
    
    fileBox.contentView = fileStack;
    [stackView addView:fileBox inGravity:NSStackViewGravityTop];
    
    // Output directory selection
    NSBox *outputBox = [[NSBox alloc] init];
    outputBox.title = @"Output Directory";
    NSStackView *outputStack = [[NSStackView alloc] init];
    outputStack.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    outputStack.spacing = 10;
    
    self.outputButton = [[NSButton alloc] init];
    [self.outputButton setTitle:@"Select Directory"];
    [self.outputButton setButtonType:NSButtonTypeMomentaryPushIn];
    [self.outputButton setBezelStyle:NSBezelStyleRounded];
    [self.outputButton setTarget:self];
    [self.outputButton setAction:@selector(selectDirectory:)];
    [outputStack addView:self.outputButton inGravity:NSStackViewGravityLeading];
    
    self.outputLabel = [[NSTextField alloc] init];
    self.outputLabel.stringValue = @"No directory selected";
    self.outputLabel.editable = NO;
    self.outputLabel.bezeled = NO;
    self.outputLabel.drawsBackground = NO;
    self.outputLabel.font = [NSFont systemFontOfSize:11];
    self.outputLabel.textColor = [NSColor secondaryLabelColor];
    [outputStack addView:self.outputLabel inGravity:NSStackViewGravityLeading];
    
    outputBox.contentView = outputStack;
    [stackView addView:outputBox inGravity:NSStackViewGravityTop];
    
    // Password entry with show/hide toggle
    NSBox *passBox = [[NSBox alloc] init];
    passBox.title = @"Password";
    passBox.boxType = NSBoxPrimary;
    passBox.cornerRadius = 5.0;
    NSStackView *passStack = [[NSStackView alloc] init];
    passStack.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    passStack.spacing = 8;
    passStack.edgeInsets = NSEdgeInsetsMake(10, 10, 10, 10);
    passStack.distribution = NSStackViewDistributionFill;
    
    self.passwordField = [[NSSecureTextField alloc] init];
    self.passwordField.placeholderString = @"Enter your password";
    self.passwordField.editable = YES;
    self.passwordField.enabled = YES;
    self.isPasswordSecure = YES;
    [self.passwordField setTranslatesAutoresizingMaskIntoConstraints:NO];
    [passStack addView:self.passwordField inGravity:NSStackViewGravityLeading];
    
    // Set minimum width for password field
    [self.passwordField.widthAnchor constraintGreaterThanOrEqualToConstant:300].active = YES;
    
    // Ensure the field can become first responder
    [self.passwordField setRefusesFirstResponder:NO];
    
    self.showPasswordButton = [[NSButton alloc] init];
    [self.showPasswordButton setTitle:@"Show"];
    [self.showPasswordButton setButtonType:NSButtonTypeToggle];
    [self.showPasswordButton setBezelStyle:NSBezelStyleRounded];
    [self.showPasswordButton setTarget:self];
    [self.showPasswordButton setAction:@selector(togglePasswordVisibility:)];
    [self.showPasswordButton sizeToFit];
    [passStack addView:self.showPasswordButton inGravity:NSStackViewGravityTrailing];
    
    passBox.contentView = passStack;
    [stackView addView:passBox inGravity:NSStackViewGravityTop];
    
    // Process button with better styling
    self.processButton = [[NSButton alloc] init];
    [self.processButton setTitle:@"Process"];
    [self.processButton setButtonType:NSButtonTypeMomentaryPushIn];
    [self.processButton setBezelStyle:NSBezelStyleRounded];
    [self.processButton setKeyEquivalent:@"\r"]; // Enter key
    [self.processButton setTarget:self];
    [self.processButton setAction:@selector(processFile:)];
    [self.processButton setEnabled:NO];
    // Make it prominent
    NSFont *buttonFont = [NSFont boldSystemFontOfSize:13];
    [self.processButton setFont:buttonFont];
    [stackView addView:self.processButton inGravity:NSStackViewGravityTop];
    
    // Progress bar
    self.progressBar = [[NSProgressIndicator alloc] init];
    [self.progressBar setStyle:NSProgressIndicatorStyleBar];
    [self.progressBar setIndeterminate:NO];
    [self.progressBar setDoubleValue:0.0];
    [stackView addView:self.progressBar inGravity:NSStackViewGravityTop];
    
    // Status label with better styling
    self.statusLabel = [[NSTextField alloc] init];
    self.statusLabel.stringValue = @"Ready";
    self.statusLabel.editable = NO;
    self.statusLabel.bezeled = NO;
    self.statusLabel.drawsBackground = NO;
    self.statusLabel.preferredMaxLayoutWidth = 500;
    self.statusLabel.font = [NSFont systemFontOfSize:11];
    self.statusLabel.textColor = [NSColor secondaryLabelColor];
    self.statusLabel.alignment = NSTextAlignmentCenter;
    [stackView addView:self.statusLabel inGravity:NSStackViewGravityTop];
    
    // Auto layout
    stackView.translatesAutoresizingMaskIntoConstraints = NO;
    [contentView addConstraints:@[
        [stackView.topAnchor constraintEqualToAnchor:contentView.topAnchor],
        [stackView.leadingAnchor constraintEqualToAnchor:contentView.leadingAnchor],
        [stackView.trailingAnchor constraintEqualToAnchor:contentView.trailingAnchor],
        [stackView.bottomAnchor constraintEqualToAnchor:contentView.bottomAnchor]
    ]];
    
    [self.window makeKeyAndOrderFront:nil];
    
    // Ensure password field can receive input - make it first responder after window is shown
    dispatch_async(dispatch_get_main_queue(), ^{
        if ([self.passwordField acceptsFirstResponder]) {
            [self.window makeFirstResponder:self.passwordField];
        }
    });
}

- (IBAction)selectFile:(id)sender {
    BOOL isEncrypt = (self.encryptRadio.state == NSControlStateValueOn);
    
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.allowsMultipleSelection = NO;
    panel.canChooseDirectories = NO;
    panel.canChooseFiles = YES;
    
    if (isEncrypt) {
        panel.allowedContentTypes = @[[UTType typeWithFilenameExtension:@"png"]];
        panel.title = @"Select PNG File";
    } else {
        panel.allowedContentTypes = @[[UTType typeWithFilenameExtension:@"imgc"]];
        panel.title = @"Select .imgc File";
    }
    
    if ([panel runModal] == NSModalResponseOK) {
        self.selectedFile = panel.URL.path;
        self.fileLabel.stringValue = [self.selectedFile lastPathComponent];
        [self updateProcessButton];
    }
}

- (IBAction)selectDirectory:(id)sender {
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.allowsMultipleSelection = NO;
    panel.canChooseDirectories = YES;
    panel.canChooseFiles = NO;
    panel.title = @"Select Output Directory";
    
    // Default to user's home directory
    panel.directoryURL = [NSURL fileURLWithPath:NSHomeDirectory()];
    
    if ([panel runModal] == NSModalResponseOK) {
        self.outputDirectory = panel.URL.path;
        self.outputLabel.stringValue = [self.outputDirectory lastPathComponent];
        [self updateProcessButton];
    }
}

- (void)updateProcessButton {
    BOOL enabled = (self.selectedFile != nil && self.outputDirectory != nil);
    [self.processButton setEnabled:enabled];
}

- (IBAction)processFile:(id)sender {
    if (!self.selectedFile || !self.outputDirectory) {
        [self updateStatus:@"Error: Please select file and output directory" isError:YES];
        return;
    }
    
    NSString *password = self.passwordField.stringValue;
    if (password.length == 0) {
        [self updateStatus:@"Error: Password cannot be empty" isError:YES];
        return;
    }
    
    BOOL isEncrypt = (self.encryptRadio.state == NSControlStateValueOn);
    
    // Generate output path
    NSString *inputName = [self.selectedFile lastPathComponent];
    NSString *baseName = [inputName stringByDeletingPathExtension];
    NSString *extension = isEncrypt ? @"imgc" : @"png";
    NSString *outputFile = [baseName stringByAppendingPathExtension:extension];
    NSString *outputPath = [self.outputDirectory stringByAppendingPathComponent:outputFile];
    
    // Show progress
    [self.progressBar setDoubleValue:0.5];
    [self.processButton setEnabled:NO];
    [self updateStatus:isEncrypt ? @"Encrypting..." : @"Decrypting..." isError:NO];
    
    // Process file
    int result;
    if (isEncrypt) {
        result = encrypt_file([self.selectedFile UTF8String], [outputPath UTF8String], [password UTF8String]);
    } else {
        result = decrypt_file([self.selectedFile UTF8String], [outputPath UTF8String], [password UTF8String]);
    }
    
    [self.progressBar setDoubleValue:1.0];
    [self.processButton setEnabled:YES];
    
    if (result == 0) {
        NSString *message = [NSString stringWithFormat:@"Successfully %@ to: %@", 
                           isEncrypt ? @"encrypted" : @"decrypted", outputPath];
        [self updateStatus:message isError:NO];
    } else {
        [self updateStatus:isEncrypt ? @"Error: Encryption failed" : @"Error: Decryption failed (wrong password?)" isError:YES];
    }
    
    // Reset progress bar after a moment
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1.0 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        [self.progressBar setDoubleValue:0.0];
    });
}

- (IBAction)operationChanged:(id)sender {
    // Clear file selection when operation changes
    self.selectedFile = nil;
    self.fileLabel.stringValue = @"No file selected";
    [self updateProcessButton];
    [self updateStatus:@"Operation mode changed" isError:NO];
}

- (IBAction)togglePasswordVisibility:(id)sender {
    BOOL showPassword = (self.showPasswordButton.state == NSControlStateValueOn);
    NSString *currentValue = self.passwordField.stringValue;
    NSView *parent = self.passwordField.superview;
    NSRect frame = self.passwordField.frame;
    
    if (showPassword && self.isPasswordSecure) {
        // Convert secure field to regular text field
        NSTextField *textField = [[NSTextField alloc] initWithFrame:frame];
        textField.stringValue = currentValue;
        textField.placeholderString = @"Enter your password";
        textField.editable = YES;
        textField.enabled = YES;
        [textField setRefusesFirstResponder:NO];
        [textField setTranslatesAutoresizingMaskIntoConstraints:NO];
        [textField.widthAnchor constraintGreaterThanOrEqualToConstant:300].active = YES;
        [parent replaceSubview:self.passwordField with:textField];
        self.passwordField = textField;
        self.isPasswordSecure = NO;
        [self.showPasswordButton setTitle:@"Hide"];
        [self.window makeFirstResponder:textField];
    } else if (!showPassword && !self.isPasswordSecure) {
        // Convert back to secure field
        NSSecureTextField *secureField = [[NSSecureTextField alloc] initWithFrame:frame];
        secureField.stringValue = currentValue;
        secureField.placeholderString = @"Enter your password";
        secureField.editable = YES;
        secureField.enabled = YES;
        [secureField setRefusesFirstResponder:NO];
        [secureField setTranslatesAutoresizingMaskIntoConstraints:NO];
        [secureField.widthAnchor constraintGreaterThanOrEqualToConstant:300].active = YES;
        [parent replaceSubview:self.passwordField with:secureField];
        self.passwordField = secureField;
        self.isPasswordSecure = YES;
        [self.showPasswordButton setTitle:@"Show"];
        [self.window makeFirstResponder:secureField];
    }
}

- (void)updateStatus:(NSString *)message isError:(BOOL)isError {
    self.statusLabel.stringValue = message;
    if (isError) {
        self.statusLabel.textColor = [NSColor systemRedColor];
        self.statusLabel.font = [NSFont boldSystemFontOfSize:11];
    } else {
        if ([message containsString:@"Successfully"]) {
            self.statusLabel.textColor = [NSColor systemGreenColor];
            self.statusLabel.font = [NSFont boldSystemFontOfSize:11];
        } else {
            self.statusLabel.textColor = [NSColor secondaryLabelColor];
            self.statusLabel.font = [NSFont systemFontOfSize:11];
        }
    }
}

@end

int launch_gui(int argc __attribute__((unused)), char *argv[] __attribute__((unused))) {
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        AppDelegate *delegate = [[AppDelegate alloc] init];
        app.delegate = delegate;
        [app run];
    }
    return 0;
}

