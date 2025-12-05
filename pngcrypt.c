#ifdef __APPLE__
// macOS - use Cocoa GUI
extern int launch_gui(int argc, char *argv[]);
#else
// Linux - use GTK GUI
#include "gui.h"
#endif

int main(int argc, char *argv[]) {
    // Always launch GUI
    return launch_gui(argc, argv);
}

