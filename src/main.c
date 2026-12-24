#include "baseline.h"
#include "hash.h"
#include <errno.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "cli.h"
#include <sys/stat.h>
#include <unistd.h>
#include <dirent.h>
#include <time.h>
#include <sys/types.h>
#include <pwd.h>
#include <grp.h>
int main(int argc, char *argv[])
{
    show_banner();
    unsigned char hash[SHA256_DIGEST_LENGTH];
    if (argc == 1)
    {
        show_help();
        return 0;
    }

    if (strcmp(argv[1], "init") == 0)
    {
        if (argc != 3)
        {
            printf("Usage: ./fim init <path>\n");
            return 1;
        }

        printf("Init command selected\n");
        printf("Target: %s\n", argv[2]);

        struct stat info;

if (stat(argv[2], &info) != 0)
{
    printf("Error: Cannot access target path\n");
    return 1;
}
if (!S_ISDIR(info.st_mode))
{
    printf("Error: Target is not a directory\n");
    return 1;
}
else{
    printf("Directory validation successful\n");
}

if(access(argv[2],R_OK)==-1)
{
    printf("Error: Directory is not readable\n");
    return 1;
}
else if(access(argv[2],X_OK)==-1)
{
    printf("Error: Directory is not accessible\n");
    return 1;
}
else{
    printf("Directory permission verified\n");
}

DIR *dir = opendir(argv[2]);
struct dirent *entry;
if (dir == NULL)
{
    perror("opendir");
    return 1;
}
FILE *baseline = create_baseline("baseline.txt");

if (baseline == NULL)
{
    closedir(dir);
    return 1;
}

int init_failed = 0;

while ((entry = readdir(dir)) != NULL)
{
if (strcmp(entry->d_name, ".") != 0 &&
    strcmp(entry->d_name, "..") != 0)
{
    struct stat meta;
    char permissions[11]="----------";
    char full_path[1024];
    int path_length = snprintf(full_path, sizeof(full_path), "%s%s%s", argv[2],
        (argv[2][strlen(argv[2])-1] == '/' ? "" : "/"),
        entry->d_name);
    if (path_length < 0 || (size_t)path_length >= sizeof(full_path))
    {
        fprintf(stderr, "File Path Too Long: %s\n", entry->d_name);
        init_failed = 1;
        break;
    }
    int result = stat(full_path, &meta);
    if (result == -1)
    {
        perror("stat");
        init_failed = 1;
        break;
    }
    struct  passwd* user_info;
    user_info = getpwuid(meta.st_uid);
    if(user_info != NULL)
    {
        printf("Owner Name : %s\n", user_info->pw_name);
    }
    else{
        printf("Owner Name : Unknown\n");
    }
    struct group* group_info;
    group_info = getgrgid(meta.st_gid);
    if(group_info != NULL)
    {
        printf("Group Name : %s\n", group_info->gr_name);
    }
    else{
        printf("Group Name : Unknown\n");
    }
    if (meta.st_mode & S_IRUSR)
    {
        permissions[1] = 'r';
        printf("Owner Read : Yes\n");
    }
        else{
            printf("Owner Read : No\n");
        }
    if(meta.st_mode & S_IWUSR)
    {
        permissions[2] = 'w';
        printf("Owner Write : Yes\n");
    }
    else{
        printf("Owner Write : No\n");
    }
    if(meta.st_mode & S_IXUSR)
    {
        permissions[3] = 'x';
        printf("Owner Execute : Yes\n");
    }
    else{
        printf("Owner Execute : No\n");
    }
    if(meta.st_mode & S_IRGRP)
    {
        permissions[4] = 'r';
        printf("Group Read : Yes\n");
    }
    else{
        printf("Group Read : No\n");
    }
    if(meta.st_mode & S_IWGRP)
      {
          permissions[5] = 'w';
          printf("Group Write : Yes\n");
      }
      else{
          printf("Group Write : No\n");
      }
      if(meta.st_mode & S_IXGRP)
       {
           permissions[6] = 'x';
           printf("Group Execute : Yes\n");
       }
       else{
           printf("Group Execute : No\n");
       }
       if(meta.st_mode & S_IROTH)
       {
           permissions[7] = 'r';
           printf("Other Read : Yes\n");
       }
       else{
           printf("Other Read : No\n");
       }
       if(meta.st_mode & S_IWOTH)
       {
           permissions[8] = 'w';
           printf("Other Write : Yes\n");
       }
       else{
           printf("Other Write : No\n");
       }
       if(meta.st_mode & S_IXOTH)
       {
           permissions[9] = 'x';
           printf("Other Execute : Yes\n");
       }
       else{
           printf("Other Execute : No\n");
       }

       if (S_ISREG(meta.st_mode))
       {
           permissions[0] = '-';
           printf("Regular File\n");
       }
    else if(S_ISDIR(meta.st_mode))
    {
        permissions[0] = 'd';
        printf("Directory\n");
    }
    else{
        permissions[0] = '?';
        printf("Other Type\n");
    }
    printf("%s\n", permissions);
    printf("%s\n", entry->d_name);
   if (S_ISREG(meta.st_mode))
{
    if (calculate_sha256(full_path, hash) == 1)
    {
        printf("SHA-256 : ");
    if (save_baseline_entry(baseline, full_path, hash,&meta) == 0)
{
    fprintf(stderr, "Baseline Entry Save Failed\n");
    init_failed = 1;
    break;
}
        for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
        {
            printf("%02x", hash[i]);
        }
        printf("\n");
    }
    else
    {
        fprintf(stderr, "SHA-256 Calculation Failed\n");
        init_failed = 1;
        break;
    }
}
    printf("File Size: %jd bytes\n", (intmax_t)meta.st_size);
    printf("Inode Number : %ju\n", (uintmax_t)meta.st_ino);
    printf("Owner User ID : %ju\n", (uintmax_t)meta.st_uid);
    printf("Group ID : %ju\n", (uintmax_t)meta.st_gid);
    printf("Hard Link Count : %ju\n", (uintmax_t)meta.st_nlink);
    printf("Last Modified : %s", ctime(&meta.st_mtime));
    printf("Last Accessed : %s", ctime(&meta.st_atime));
}
}
closedir(dir);

if (close_baseline(baseline) == 0)
    init_failed = 1;

if (init_failed)
{
    remove("baseline.txt");
    fprintf(stderr, "Initialization Failed: Baseline was not completed.\n");
    return 1;
}

printf("Baseline Created Successfully\n");
    }

        else if (strcmp(argv[1], "scan") == 0)
        {
            if (argc != 3)
            {
                printf("Usage: ./fim scan <path>\n");
                return 1;
            }

            printf("Scan command selected\n");
            printf("Target: %s\n", argv[2]);
            FILE *baseline = fopen("baseline.txt", "r");

if (baseline == NULL)
{
    printf("Baseline File Open Failed\n");
    return 1;
}
struct stat info;

if (stat(argv[2], &info) != 0)
{
    printf("Error: Cannot access target path\n");
    fclose(baseline);
    return 1;
}

if (!S_ISDIR(info.st_mode))
{
    printf("Error: Target is not a directory\n");
    fclose(baseline);
    return 1;
}

printf("Directory validation successful\n");

DIR *dir = opendir(argv[2]);
if(dir==NULL)
{
    printf("Scan Directory Open Failed\n");
    fclose(baseline);
    return 1;
}

if (validate_baseline(baseline) == 0)
{
    printf("Baseline Validation Failed. Scan Aborted\n");
    closedir(dir);
    fclose(baseline);
    return 1;
}

ScanStats stats = {0};
int scan_failed = 0;

struct dirent *entry;
while ((entry = readdir(dir)) != NULL)
{
if(strcmp(entry->d_name,".")!=0 && strcmp(entry->d_name,"..")!=0)
{
    char full_path[1024];
   int path_length = snprintf(full_path, sizeof(full_path), "%s%s%s", argv[2],
       (argv[2][strlen(argv[2])-1] == '/' ? "" : "/"),
       entry->d_name);
   if (path_length < 0 || (size_t)path_length >= sizeof(full_path))
   {
       fprintf(stderr, "File Path Too Long: %s\n", entry->d_name);
       scan_failed = 1;
       continue;
   }
    struct stat meta;
    if(stat(full_path, &meta)==-1)
    {
        printf("Scan File Stat Failed\n");
        scan_failed = 1;
        continue;
    }
    if (S_ISREG(meta.st_mode))
{
if(calculate_sha256(full_path,hash)!=1)
{
    printf("Scan SHA-256 Calculation Failed\n");
    scan_failed = 1;
    continue;
}
else{
    rewind(baseline);
    read_baseline(baseline, full_path, hash, &meta, &stats);
}
}
}
}
check_deleted_files(baseline, argv[2], &stats);
closedir(dir);
fclose(baseline);

if (scan_failed)
{
    fprintf(stderr, "Scan Aborted: One or more files could not be processed.\n");
    return 1;
}

unsigned long total = stats.unchanged + stats.modified +
                      stats.new_files + stats.deleted;

printf("\n%s+----------------------------------+%s\n", COLOR_CYAN, COLOR_RESET);
printf("%s|           SCAN SUMMARY           |%s\n", COLOR_CYAN, COLOR_RESET);
printf("%s+----------------------------------+%s\n", COLOR_CYAN, COLOR_RESET);
printf("%s|%s Unchanged Files : %-14lu %s|%s\n", COLOR_CYAN, COLOR_RESET, stats.unchanged, COLOR_CYAN, COLOR_RESET);
printf("%s|%s Modified Files  : %-14lu %s|%s\n", COLOR_CYAN, COLOR_RESET, stats.modified, COLOR_CYAN, COLOR_RESET);
printf("%s|%s New Files       : %-14lu %s|%s\n", COLOR_CYAN, COLOR_RESET, stats.new_files, COLOR_CYAN, COLOR_RESET);
printf("%s|%s Deleted Files   : %-14lu %s|%s\n", COLOR_CYAN, COLOR_RESET, stats.deleted, COLOR_CYAN, COLOR_RESET);
printf("%s+----------------------------------+%s\n", COLOR_CYAN, COLOR_RESET);
printf("%s|%s Total Events     : %-14lu %s|%s\n", COLOR_CYAN, COLOR_RESET, total, COLOR_CYAN, COLOR_RESET);
printf("%s+----------------------------------+%s\n", COLOR_CYAN, COLOR_RESET);
printf("%sScan Completed Successfully%s\n", COLOR_GREEN, COLOR_RESET);

        }
    else if (strcmp(argv[1], "report") == 0)
    {
        if (argc != 2)
        {
            printf("Usage: ./fim report\n");
            return 1;
        }

        printf("Report command selected\n");
        if (generate_report("baseline.txt") == 0)
{
    return 1;
}
    }
    else
    {
        printf("Unknown command: %s\n", argv[1]);
        show_help();
        return 1;
    }

    return 0;
}
