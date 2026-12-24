
#ifndef BASELINE_H
#define BASELINE_H

#include <stdio.h>
#include <sys/stat.h>

FILE *create_baseline(const char *filename);
int close_baseline(FILE *baseline);

void read_baseline(FILE *baseline, const char *filepath,
                   const unsigned char *hash, const struct stat *meta);

void check_deleted_files(FILE *baseline, const char *directory);

int save_baseline_entry(FILE *baseline, const char *filepath,
                        const unsigned char *hash,
                        const struct stat *meta);

int validate_baseline(FILE *baseline);

int generate_report(const char *filename);

#endif
