#define _GNU_SOURCE
#include "ui_prefs.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static void get_prefs_path(char *dir, size_t dcap, char *path, size_t pcap) {
    const char *home = getenv("HOME");
    if (!home || !*home) home = "/tmp";
    snprintf(dir, dcap, "%s/.config/wirepulse", home);
    snprintf(path, pcap, "%s/ui.conf", dir);
}

int ui_prefs_load_dark_mode(void) {
    char dir[512], path[576];
    get_prefs_path(dir, sizeof(dir), path, sizeof(path));
    FILE *f = fopen(path, "r");
    if (!f) return 0; /* Light mode default per design system */
    int dark = 0;
    if (fscanf(f, "dark=%d", &dark) != 1) dark = 0;
    fclose(f);
    return (dark == 1) ? 1 : 0;
}

void ui_prefs_save_dark_mode(int dark) {
    char dir[512], path[576];
    get_prefs_path(dir, sizeof(dir), path, sizeof(path));
    mkdir(dir, 0700);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
    FILE *f = fdopen(fd, "w");
    if (!f) { close(fd); return; }
    fprintf(f, "dark=%d\n", dark ? 1 : 0);
    fclose(f);
}

