#include "gui.h"
#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define MAGIC "IMGC"
#define VERSION 1
#define MAX_FILENAME_LEN 256

// File format header structure
typedef struct {
    char magic[4];
    uint8_t version;
    uint16_t filename_len;
    uint8_t salt[SALT_SIZE];
} imgc_header_t;

// GUI widget references
typedef struct {
    GtkWidget *window;
    GtkWidget *encrypt_radio;
    GtkWidget *decrypt_radio;
    GtkWidget *file_button;
    GtkWidget *file_label;
    GtkWidget *output_button;
    GtkWidget *output_label;
    GtkWidget *password_entry;
    GtkWidget *process_button;
    GtkWidget *status_label;
    GtkWidget *progress_bar;
    char *selected_file;
    char *output_directory;
} AppWidgets;

// Forward declarations
static void on_file_select_clicked(GtkWidget *widget, gpointer data);
static void on_output_select_clicked(GtkWidget *widget, gpointer data);
static void on_process_clicked(GtkWidget *widget, gpointer data);
static void on_window_destroy(GtkWidget *widget, gpointer data);
static void update_status(AppWidgets *widgets, const char *message, gboolean is_error);
static char* generate_output_path(const char *input_path, const char *output_dir, gboolean is_encrypt);
static gboolean reset_progress_bar(gpointer data);

// Encryption function (moved from pngcrypt.c for GUI use)
int encrypt_file(const char *input_path, const char *output_path, const char *password) {
    FILE *input = fopen(input_path, "rb");
    if (!input) {
        return 1;
    }
    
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
    if (!filename) {
        filename = strrchr(input_path, '\\');
    }
    if (!filename) {
        filename = input_path;
    } else {
        filename++;
    }
    
    size_t filename_len = strlen(filename);
    if (filename_len > MAX_FILENAME_LEN) {
        filename_len = MAX_FILENAME_LEN;
    }
    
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
    
    if (fwrite(&header, sizeof(imgc_header_t), 1, output) != 1) {
        fclose(output);
        free(file_data);
        free(encrypted_data);
        return 1;
    }
    
    if (fwrite(filename, 1, filename_len, output) != filename_len) {
        fclose(output);
        free(file_data);
        free(encrypted_data);
        return 1;
    }
    
    if (fwrite(encrypted_data, 1, file_size, output) != (size_t)file_size) {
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

// Decryption function (moved from pngcrypt.c for GUI use)
int decrypt_file(const char *input_path, const char *output_path, const char *password) {
    FILE *input = fopen(input_path, "rb");
    if (!input) {
        return 1;
    }
    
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

static char* generate_output_path(const char *input_path, const char *output_dir, gboolean is_encrypt) {
    const char *filename = strrchr(input_path, '/');
    if (!filename) {
        filename = strrchr(input_path, '\\');
    }
    if (!filename) {
        filename = input_path;
    } else {
        filename++;
    }
    
    char *base_name = g_strdup(filename);
    char *ext = strrchr(base_name, '.');
    
    if (is_encrypt) {
        // Change extension to .imgc
        if (ext) {
            *ext = '\0';
        }
        char *new_filename = g_strdup_printf("%s.imgc", base_name);
        char *output_path = g_build_filename(output_dir, new_filename, NULL);
        g_free(base_name);
        g_free(new_filename);
        return output_path;
    } else {
        // Change extension to .png
        if (ext && strcmp(ext, ".imgc") == 0) {
            *ext = '\0';
        }
        char *new_filename = g_strdup_printf("%s.png", base_name);
        char *output_path = g_build_filename(output_dir, new_filename, NULL);
        g_free(base_name);
        g_free(new_filename);
        return output_path;
    }
}

static void update_status(AppWidgets *widgets, const char *message, gboolean is_error) {
    gtk_label_set_text(GTK_LABEL(widgets->status_label), message);
    if (is_error) {
        gtk_widget_set_name(widgets->status_label, "error-label");
    } else {
        gtk_widget_set_name(widgets->status_label, "success-label");
    }
}

static void on_file_select_clicked(GtkWidget *widget, gpointer data) {
    AppWidgets *widgets = (AppWidgets *)data;
    gboolean is_encrypt = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(widgets->encrypt_radio));
    
    GtkWidget *dialog = gtk_file_chooser_dialog_new(
        is_encrypt ? "Select PNG File" : "Select .imgc File",
        GTK_WINDOW(widgets->window),
        is_encrypt ? GTK_FILE_CHOOSER_ACTION_OPEN : GTK_FILE_CHOOSER_ACTION_OPEN,
        "_Cancel", GTK_RESPONSE_CANCEL,
        "_Open", GTK_RESPONSE_ACCEPT,
        NULL);
    
    // Set file filter
    GtkFileFilter *filter = gtk_file_filter_new();
    if (is_encrypt) {
        gtk_file_filter_set_name(filter, "PNG Images");
        gtk_file_filter_add_pattern(filter, "*.png");
        gtk_file_filter_add_pattern(filter, "*.PNG");
    } else {
        gtk_file_filter_set_name(filter, "Encrypted Images");
        gtk_file_filter_add_pattern(filter, "*.imgc");
        gtk_file_filter_add_pattern(filter, "*.IMGC");
    }
    gtk_file_chooser_add_filter(GTK_FILE_CHOOSER(dialog), filter);
    
    if (gtk_dialog_run(GTK_DIALOG(dialog)) == GTK_RESPONSE_ACCEPT) {
        char *filename = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(dialog));
        if (widgets->selected_file) {
            g_free(widgets->selected_file);
        }
        widgets->selected_file = filename;
        gtk_label_set_text(GTK_LABEL(widgets->file_label), filename);
        gtk_widget_set_sensitive(widgets->process_button, TRUE);
    }
    
    gtk_widget_destroy(dialog);
}

static void on_output_select_clicked(GtkWidget *widget, gpointer data) {
    AppWidgets *widgets = (AppWidgets *)data;
    
    GtkWidget *dialog = gtk_file_chooser_dialog_new(
        "Select Output Directory",
        GTK_WINDOW(widgets->window),
        GTK_FILE_CHOOSER_ACTION_SELECT_FOLDER,
        "_Cancel", GTK_RESPONSE_CANCEL,
        "_Select", GTK_RESPONSE_ACCEPT,
        NULL);
    
    // Set default to user's home directory
    const char *home = g_get_home_dir();
    if (home) {
        gtk_file_chooser_set_current_folder(GTK_FILE_CHOOSER(dialog), home);
    }
    
    if (gtk_dialog_run(GTK_DIALOG(dialog)) == GTK_RESPONSE_ACCEPT) {
        char *dirname = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(dialog));
        if (widgets->output_directory) {
            g_free(widgets->output_directory);
        }
        widgets->output_directory = dirname;
        gtk_label_set_text(GTK_LABEL(widgets->output_label), dirname);
    }
    
    gtk_widget_destroy(dialog);
}

static void on_process_clicked(GtkWidget *widget, gpointer data) {
    AppWidgets *widgets = (AppWidgets *)data;
    
    if (!widgets->selected_file) {
        update_status(widgets, "Error: Please select an input file", TRUE);
        return;
    }
    
    if (!widgets->output_directory) {
        update_status(widgets, "Error: Please select an output directory", TRUE);
        return;
    }
    
    const char *password = gtk_entry_get_text(GTK_ENTRY(widgets->password_entry));
    if (!password || strlen(password) == 0) {
        update_status(widgets, "Error: Password cannot be empty", TRUE);
        return;
    }
    
    gboolean is_encrypt = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(widgets->encrypt_radio));
    char *output_path = generate_output_path(widgets->selected_file, widgets->output_directory, is_encrypt);
    
    // Show progress
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(widgets->progress_bar), 0.5);
    gtk_widget_set_sensitive(widgets->process_button, FALSE);
    update_status(widgets, is_encrypt ? "Encrypting..." : "Decrypting...", FALSE);
    
    // Process file
    int result;
    if (is_encrypt) {
        result = encrypt_file(widgets->selected_file, output_path, password);
    } else {
        result = decrypt_file(widgets->selected_file, output_path, password);
    }
    
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(widgets->progress_bar), 1.0);
    gtk_widget_set_sensitive(widgets->process_button, TRUE);
    
    if (result == 0) {
        char *message = g_strdup_printf("%s%s", is_encrypt ? "Successfully encrypted to: " : "Successfully decrypted to: ", output_path);
        update_status(widgets, message, FALSE);
        g_free(message);
    } else {
        update_status(widgets, is_encrypt ? "Error: Encryption failed" : "Error: Decryption failed (wrong password?)", TRUE);
    }
    
    g_free(output_path);
    
    // Reset progress bar after a moment
    g_timeout_add(1000, reset_progress_bar, widgets->progress_bar);
}

static gboolean reset_progress_bar(gpointer data) {
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(data), 0.0);
    return G_SOURCE_REMOVE;
}

static void on_window_destroy(GtkWidget *widget, gpointer data) {
    AppWidgets *widgets = (AppWidgets *)data;
    if (widgets->selected_file) {
        g_free(widgets->selected_file);
    }
    if (widgets->output_directory) {
        g_free(widgets->output_directory);
    }
    g_free(widgets);
    gtk_main_quit();
}

int launch_gui(int argc, char *argv[]) {
    gtk_init(&argc, &argv);
    
    AppWidgets *widgets = g_new0(AppWidgets, 1);
    
    // Create main window
    widgets->window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(widgets->window), "PNG Crypt");
    gtk_window_set_default_size(GTK_WINDOW(widgets->window), 500, 400);
    gtk_window_set_position(GTK_WINDOW(widgets->window), GTK_WIN_POS_CENTER);
    g_signal_connect(widgets->window, "destroy", G_CALLBACK(on_window_destroy), widgets);
    
    // Main container
    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_container_set_border_width(GTK_CONTAINER(vbox), 20);
    gtk_container_add(GTK_CONTAINER(widgets->window), vbox);
    
    // Title
    GtkWidget *title = gtk_label_new("<big><b>PNG Crypt</b></big>");
    gtk_label_set_use_markup(GTK_LABEL(title), TRUE);
    gtk_box_pack_start(GTK_BOX(vbox), title, FALSE, FALSE, 0);
    
    // Operation selection
    GtkWidget *op_frame = gtk_frame_new("Operation");
    GtkWidget *op_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_container_set_border_width(GTK_CONTAINER(op_box), 10);
    gtk_container_add(GTK_CONTAINER(op_frame), op_box);
    
    widgets->encrypt_radio = gtk_radio_button_new_with_label(NULL, "Encrypt PNG");
    widgets->decrypt_radio = gtk_radio_button_new_with_label_from_widget(
        GTK_RADIO_BUTTON(widgets->encrypt_radio), "Decrypt .imgc");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(widgets->encrypt_radio), TRUE);
    
    gtk_box_pack_start(GTK_BOX(op_box), widgets->encrypt_radio, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(op_box), widgets->decrypt_radio, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(vbox), op_frame, FALSE, FALSE, 0);
    
    // File selection
    GtkWidget *file_frame = gtk_frame_new("Input File");
    GtkWidget *file_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_container_set_border_width(GTK_CONTAINER(file_box), 10);
    gtk_container_add(GTK_CONTAINER(file_frame), file_box);
    
    widgets->file_button = gtk_button_new_with_label("Select File");
    widgets->file_label = gtk_label_new("No file selected");
    gtk_label_set_ellipsize(GTK_LABEL(widgets->file_label), PANGO_ELLIPSIZE_MIDDLE);
    gtk_label_set_max_width_chars(GTK_LABEL(widgets->file_label), 40);
    
    g_signal_connect(widgets->file_button, "clicked", G_CALLBACK(on_file_select_clicked), widgets);
    
    gtk_box_pack_start(GTK_BOX(file_box), widgets->file_button, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(file_box), widgets->file_label, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(vbox), file_frame, FALSE, FALSE, 0);
    
    // Output directory selection
    GtkWidget *output_frame = gtk_frame_new("Output Directory");
    GtkWidget *output_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_container_set_border_width(GTK_CONTAINER(output_box), 10);
    gtk_container_add(GTK_CONTAINER(output_frame), output_box);
    
    widgets->output_button = gtk_button_new_with_label("Select Directory");
    widgets->output_label = gtk_label_new("No directory selected");
    gtk_label_set_ellipsize(GTK_LABEL(widgets->output_label), PANGO_ELLIPSIZE_MIDDLE);
    gtk_label_set_max_width_chars(GTK_LABEL(widgets->output_label), 40);
    
    g_signal_connect(widgets->output_button, "clicked", G_CALLBACK(on_output_select_clicked), widgets);
    
    gtk_box_pack_start(GTK_BOX(output_box), widgets->output_button, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(output_box), widgets->output_label, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(vbox), output_frame, FALSE, FALSE, 0);
    
    // Password entry
    GtkWidget *pass_frame = gtk_frame_new("Password");
    GtkWidget *pass_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 5);
    gtk_container_set_border_width(GTK_CONTAINER(pass_box), 10);
    gtk_container_add(GTK_CONTAINER(pass_frame), pass_box);
    
    widgets->password_entry = gtk_entry_new();
    gtk_entry_set_visibility(GTK_ENTRY(widgets->password_entry), FALSE);
    gtk_entry_set_placeholder_text(GTK_ENTRY(widgets->password_entry), "Enter password");
    
    gtk_box_pack_start(GTK_BOX(pass_box), widgets->password_entry, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(vbox), pass_frame, FALSE, FALSE, 0);
    
    // Process button
    widgets->process_button = gtk_button_new_with_label("Process");
    gtk_widget_set_sensitive(widgets->process_button, FALSE);
    g_signal_connect(widgets->process_button, "clicked", G_CALLBACK(on_process_clicked), widgets);
    gtk_box_pack_start(GTK_BOX(vbox), widgets->process_button, FALSE, FALSE, 0);
    
    // Progress bar
    widgets->progress_bar = gtk_progress_bar_new();
    gtk_progress_bar_set_show_text(GTK_PROGRESS_BAR(widgets->progress_bar), FALSE);
    gtk_box_pack_start(GTK_BOX(vbox), widgets->progress_bar, FALSE, FALSE, 0);
    
    // Status label
    widgets->status_label = gtk_label_new("");
    gtk_label_set_line_wrap(GTK_LABEL(widgets->status_label), TRUE);
    gtk_box_pack_start(GTK_BOX(vbox), widgets->status_label, FALSE, FALSE, 0);
    
    gtk_widget_show_all(widgets->window);
    
    gtk_main();
    
    return 0;
}

