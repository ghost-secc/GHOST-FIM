# File Integrity Monitor (FIM)

A command-line File Integrity Monitoring tool written in C for Linux systems.

FIM creates a baseline of file integrity information and compares subsequent scans against that baseline to detect changes.

## Features

- Directory validation and permission checking.
- SHA-256 hashing using OpenSSL EVP.
- File metadata collection: size, permissions, UID, GID, modification time, access time, inode and hard link count.
- Baseline creation and storage.
- Detection of unchanged, modified, new and deleted files.
- Baseline format validation.
- Baseline metadata reporting.
- Error handling for invalid paths and malformed baseline entries.

## Requirements

- Linux operating system.
- GCC or Clang C compiler.
- GNU Make.
- OpenSSL development library.

### Ubuntu Dependencies

    sudo apt update
    sudo apt install build-essential clang make libssl-dev

## Project Structure

    FIM/
    |-- include/
    |   |-- baseline.h
    |   |-- cli.h
    |   `-- hash.h
    |-- src/
    |   |-- main.c
    |   |-- cli.c
    |   |-- hash.c
    |   `-- baseline.c
    |-- Makefile
    |-- README.md
    `-- .gitignore

## Compilation

Clone the repository and enter its directory:

    git clone YOUR_REPOSITORY_URL
    cd FIM

Build the project:

    make clean
    make

The executable `fim` will be generated in the project root.

## Usage

### 1. Initialize a baseline

    ./fim init /path/to/directory

Validates the directory, collects file metadata, calculates SHA-256 hashes for regular files and saves entries in `baseline.txt` in the current working directory.

**Warning:** Running `init` again overwrites the existing baseline. Run FIM commands from a consistent working directory so the same baseline file is used.

### 2. Scan a directory

    ./fim scan /path/to/directory

Compares current files against the stored baseline.

| Status | Meaning |
|---|---|
| UNCHANGED | Hash and tracked metadata match. |
| MODIFIED | File content or tracked metadata changed. |
| NEW FILE | File is not in the baseline. |
| DELETED | Previously recorded file is missing. |

### 3. Generate a baseline report

    ./fim report

Displays stored baseline information, including file paths, hashes, metadata and total file count. This is not a historical scan report.

## Baseline Format

Each entry follows this format:

    filepath|sha256_hash|size|permissions|uid|gid|mtime

| Field | Description |
|---|---|
| filepath | File path |
| sha256_hash | SHA-256 digest |
| size | File size in bytes |
| permissions | Permissions in octal |
| uid | Owner user ID |
| gid | Group ID |
| mtime | Modification timestamp |

## Testing

Development testing includes:

- Compilation with GCC and Clang using `-Wall -Wextra -Wpedantic`.
- Baseline creation and scanning.
- Detection of modified, unchanged, new and deleted files.
- Directory paths with trailing slashes.
- Filenames containing spaces.
- Empty directory handling.
- Invalid baseline entry detection.
- Missing baseline handling.
- Baseline report generation.

## Security Considerations and Limitations

- Protect the baseline file from unauthorized modification.
- An attacker with sufficient system access could modify both monitored files and their baseline.
- Only regular files directly inside the target directory are scanned; recursive monitoring is not implemented.
- Reports show stored baseline information, not historical scan events.
- The baseline is stored locally and is not cryptographically authenticated.
- Intended for defensive monitoring on systems you own or are authorized to administer.
- Supports non-recursive scanning of regular files directly inside the target directory.

## Technologies Used

- C
- POSIX/Linux system calls
- OpenSSL EVP and SHA-256
- GCC / Clang
- GNU Make

## License

GHOST-FIM is distributed under the GHOST-FIM Custom Source-Available
License.

Users may download, install, and use an unmodified copy. Modification
and redistribution require prior written permission from the copyright
holder.

See [LICENSE](LICENSE) for the complete terms.
