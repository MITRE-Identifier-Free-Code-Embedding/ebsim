#include <stddef.h>
#include <stdio.h>

size_t count_text_lines(const char *text) {
    size_t lines = 0;
    int has_text = 0;
    char last = '\0';
    while (*text != '\0') {
        last = *text++;
        has_text = 1;
        if (last == '\n') {
            lines++;
        }
    }
    if (has_text && last != '\n') {
        lines++;
    }
    return lines;
}

unsigned int hash_text_fnv1a(const char *text) {
    unsigned int hash = 2166136261u;
    while (*text != '\0') {
        hash ^= (unsigned char)*text++;
        hash *= 16777619u;
    }
    return hash;
}

int main(int argc, char **argv) {
    const char *text = argc > 1 ? argv[1] : "first line\nsecond line\n";
    printf("lines=%zu hash=%u\n", count_text_lines(text), hash_text_fnv1a(text));
    return 0;
}
