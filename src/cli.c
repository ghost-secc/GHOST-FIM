#include <stdio.h>
#include "cli.h"

void show_banner(void)
{
    printf("\n");
    printf("%s+--------------------------------------------------+\n", COLOR_CYAN);
    printf("|                                                  |\n");
    printf("|       F I M  -  FILE INTEGRITY MONITOR           |\n");
    printf("|                                                  |\n");
    printf("+--------------------------------------------------+\n%s", COLOR_RESET);

    printf("%s  Version: 1.0%s\n", COLOR_BLUE, COLOR_RESET);
    printf("%s  Developed by GHOST%s\n", COLOR_GRAY, COLOR_RESET);
    printf("\n");
}

void show_help(void)
{
    printf("%sUSAGE%s\n", COLOR_CYAN, COLOR_RESET);
    printf("  ./fim <command> [path]\n\n");

    printf("%sCOMMANDS%s\n", COLOR_CYAN, COLOR_RESET);
    printf("  %sinit <path>%s     Create file integrity baseline\n",
           COLOR_GREEN, COLOR_RESET);
    printf("  %sscan <path>%s     Scan files against saved baseline\n",
           COLOR_GREEN, COLOR_RESET);
    printf("  %sreport%s          Display baseline report\n",
           COLOR_GREEN, COLOR_RESET);

    printf("\n%sEXAMPLES%s\n", COLOR_CYAN, COLOR_RESET);
    printf("  ./fim init /path/to/directory\n");
    printf("  ./fim scan /path/to/directory\n");
    printf("  ./fim report\n");

    printf("\n%sNOTE%s\n", COLOR_YELLOW, COLOR_RESET);
    printf("  Run ./fim without arguments to display this help.\n\n");
}
