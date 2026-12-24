# GHOST-FIM Testing Guide

## Build Verification

Build with GCC:

    make clean
    make CC=gcc

Build with Clang:

    make clean
    make CC=clang

Compiler flags:

    -Wall -Wextra -Wpedantic

## Functional Tests

The following tests have been executed successfully:

| Test | Expected Result |
|---|---|
| Initialize a directory | Baseline created successfully |
| Scan unchanged files | UNCHANGED |
| Modify an existing file | MODIFIED |
| Add a new file | NEW FILE |
| Delete a baseline file | DELETED |
| Generate baseline report | Baseline metadata displayed |

## Test Environment

- Linux environment
- GCC and Clang
- OpenSSL
- GNU Make

## Notes

These tests cover core functionality and basic build verification.
They do not constitute exhaustive security testing or guarantee
correct behavior on every Linux distribution.
