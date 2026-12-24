#include "baseline.h"
#include "hash.h"
#include <errno.h>
#include <openssl/sha.h>
#include <stdio.h>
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
    printf("File Integrity Monitor\n");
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

while ((entry = readdir(dir)) != NULL)
{
if (strcmp(entry->d_name, ".") != 0 &&
    strcmp(entry->d_name, "..") != 0)
{
    struct stat meta;
    char permissions[11]="----------";
    char full_path[1024];
    snprintf(full_path, sizeof(full_path), "%s%s%s", argv[2],
         (argv[2][strlen(argv[2])-1] == '/' ? "" : "/"),
         entry->d_name);
    int result = stat(full_path, &meta);
    if (result == -1)
    {
        perror("stat");
        continue;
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
    printf("Baseline Entry Save Failed\n");
}
        for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
        {
            printf("%02x", hash[i]);
        }
        printf("\n");
    }
    else
    {
        printf("SHA-256 Calculation Failed\n");
    }
}
    printf("File Size: %ld bytes\n", (long)meta.st_size);
    printf("Inode Number : %ld\n", meta.st_ino);
    printf("Owner User ID : %u\n", meta.st_uid);
    printf("Group ID : %u\n", meta.st_gid);
    printf("Hard Link Count : %u\n", meta.st_nlink);
    printf("Last Modified : %s", ctime(&meta.st_mtime));
    printf("Last Accessed : %s", ctime(&meta.st_atime));
}
}
closedir(dir);
if (close_baseline(baseline) == 0)
{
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

struct dirent *entry;
while ((entry = readdir(dir)) != NULL)
{
if(strcmp(entry->d_name,".")!=0 && strcmp(entry->d_name,"..")!=0)
{
    char full_path[1024];
   snprintf(full_path, sizeof(full_path), "%s%s%s", argv[2],
         (argv[2][strlen(argv[2])-1] == '/' ? "" : "/"),
         entry->d_name);
    struct stat meta;
    if(stat(full_path, &meta)==-1)
    {
        printf("Scan File Stat Failed\n");
        continue;
    }
    if (S_ISREG(meta.st_mode))
{
if(calculate_sha256(full_path,hash)!=1)
{
    printf("Scan SHA-256 Calculation Failed\n");
    continue;
}
else{
    rewind(baseline);
    read_baseline(baseline, full_path, hash,&meta);
}
}
}
}
check_deleted_files(baseline, argv[2]);
closedir(dir);
fclose(baseline);
printf("Scan Completed\n");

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
