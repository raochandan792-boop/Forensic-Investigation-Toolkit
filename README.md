# Security Toolkit

A Python-based security toolkit that brings together multiple
security-checking and digital-investigation utilities in one menu-driven
application.

## Features

The application provides the following eight tools:

\---

No.                     Tool                    Description

\---

1                       Website Security Check  Runs a security check
against a website.

2                       Password Leak Checker   Provides a
password-leak checking
function.

3                       Hash Identifier         Helps identify a hash
type.

4                       Hash Verification (Mock Verifies a hash against
DB)                     a mock database.

5                       Network Security        Scans network ports and
Scanner                 displays detected
services with risk
information.

6                       File Integrity Checker  Uses SHA-256 hashes to
detect files that are
new or have changed
since a saved baseline.

7                       Digital Evidence        Identifies file types
Analyzer                by inspecting their
file signatures (magic
bytes), rather than
relying only on file
extensions.

8                       Browser History         Reads Chrome browser
Analyzer (Chrome)       history and displays
recorded search queries
with timestamps.
---

## Module Details

### 1\. Website Security Check

Available from menu option `1` through the `check\_website()` function.

### 2\. Password Leak Checker

Available from menu option `2` through the `password\_leak\_check()`
function.

### 3\. Hash Identifier

Available from menu option `3` through the `identify\_hash()` function.

### 4\. Hash Verification (Mock DB)

Available from menu option `4` through the `verify\_login()` function.
The menu labels this feature as a mock database verification.

### 5\. Network Security Scanner

Available from menu option `5` through the `network\_scan()` function.

The visible code shows that the scanner reports ports and associated
services, and looks up risk information using a `RISK\_TABLE`. It prints
a completion message after the scan.

### 6\. File Integrity Checker

Available from menu option `6` through the `file\_integrity()` function.

The visible implementation includes:

* A baseline file named `.integrity\_baseline.json`.
* Recursive folder traversal using `os.walk()`.
* SHA-256 hashing through a `hash\_file()` function.
* Relative file paths as keys in the scan result.
* Exclusion of the baseline file itself from the scan.
* Handling of file-access errors by skipping files that cannot be
read.
* Comparison results reported as safe, modified, or new.

The baseline can be used to compare a later scan with the recorded file
state.

### 7\. Digital Evidence Analyzer

Available from menu option `7` through the `analyze\_file()` function.

The visible code checks file signatures (magic bytes) to identify
content types. The signatures shown include:

Signature                   Detected type

\---

`%PDF`                      PDF Document
`FF D8 FF`                  JPEG Image
`89 50 4E 47 0D 0A 1A 0A`   PNG Image
`50 4B 03 04`               ZIP Archive
`4D 5A` (`MZ`)              Windows Executable (PE)
`7F 45 4C 46`               Linux Executable (ELF)

The code also defines expected file types for extensions such as `.pdf`,
`.jpg`, `.jpeg`, `.png`, and `.zip`. This can help identify cases where
a file's extension does not match its detected content.

The image-reading portion uses Pillow. The visible error message
suggests installing it with:

``` bash
pip install pillow
```

If Pillow is unavailable, the image-reading operation reports that the
package is not installed.

### 8\. Browser History Analyzer (Chrome)

Available from menu option `8` through the `browser\_history\_analyzer()`
function.

The visible implementation includes:

* Platform-specific Chrome history locations for Windows, macOS, and
Linux.
* A `chrome\_history\_path(profile)` helper to locate a profile's
`History` database.
* Conversion of Chrome timestamps, stored as microseconds since
`1601-01-01 UTC`, into date/time values.
* Display of recorded search queries and their timestamps.
* A summary showing the total number of Google searches found.
* A completion message after the investigation.

The visible code displays up to 20 search records.

## Requirements

* Python 3
* Pillow for the image-reading functionality in the Digital Evidence
Analyzer

Install Pillow with:

``` bash
pip install pillow
```

## Menu

When the application starts, it displays a menu with these options:

``` text
1. Website security check
2. Password leak checker
3. Hash identifier
4. Hash verification (mock DB)
5. Network security scanner
6. File integrity checker
7. Digital evidence analyzer
8. Browser history analyzer (Chrome)
```

## Project File

``` text
project/
├── security\_toolkit.py
└── README.md


