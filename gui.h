#ifndef GUI_H
#define GUI_H

#include <gtk/gtk.h>

// Launch the GTK GUI application
int launch_gui(int argc, char *argv[]);

// Declare encryption/decryption functions for GUI use
int encrypt_file(const char *input_path, const char *output_path, const char *password);
int decrypt_file(const char *input_path, const char *output_path, const char *password);

#endif // GUI_H

