# AD_GEN

A simple Python tool that generates Active Directory username candidates (`sAMAccountName`, UPN, and NetBIOS) from people's names.

## Features

- Generates common username formats (like `jsmith`, `john.smith`, `smithj`, plus collision suffixes like `jsmith1`–`3`)
- Handles AD rules automatically:
  - Enforces the 20-character `sAMAccountName` limit (and flags truncated names with `--show-meta`)
  - Removes illegal AD characters (`" / \ [ ] : ; | = , + * ? < > @`) and leading/trailing dots
- Normalizes names (strips accents like `Zoë` → `Zoe`, removes apostrophes like `O'Brien` → `obrien`, splits hyphenated surnames like `Smith-Jones`)
- Expands common first-name nicknames automatically (e.g., `Robert` → `rob`, `bob`, `bobby`, `robbie`)
- No extra dependencies — Python 3 standard library only

## Usage

```bash
# Single name
python3 AD_GEN.py "John Smith"

# Generate the username in all format 
python3 AD_GEN.py -i names.txt 

# Include UPN (user@domain) and NetBIOS (DOMAIN\user) formats
python3 AD_GEN.py "John Q Smith" --domain contoso.com --netbios CONTOSO

# Use only specific formats and show which format produced each name
python3 AD_GEN.py "John Smith" -f flast,first.last,flast[N] --show-meta

# Read from a file and save output
python3 AD_GEN.py -i names.txt --domain contoso.com -o out.txt

# See all available formats
python3 AD_GEN.py --list-formats
```

## Options

| Option | What it does |
| --- | --- |
| `-i, --input-file` | Read names from a CSV, TSV, or plain text file |
| `-d, --domain` | Add UPN output (`user@domain`) |
| `-n, --netbios` | Add NetBIOS output (`DOMAIN\user`) |
| `-f, --select-format` | Comma-separated list of formats to use |
| `-l, --list-formats` | List all formats and exit |
| `-o, --output` | Save output to a file instead of printing it |
| `--max-len` | Max username length (default: `20`) |
| `--no-truncate` | Don't cut off names longer than `--max-len` |
| `--no-nicknames` | Turn off automatic nickname guessing |
| `--show-meta` | Show the format name, type (`sam`/`upn`/`netbios`), and `[TRUNCATED]` flag |

## Input File Formats

You can pass either:

- **CSV/TSV with headers** (`firstname`, `lastname`, optional `middlename`, or `*initial` columns):
  ```csv
  firstname,middlename,lastname
  John,Q,Smith
  ```
- **Plain text**, one name per line (`First Last`, `First Middle Last`, or `Last, First`):
  ```text
  John Smith
  Jane Doe
  O'Brien, Liam
  ```

## Note

Only use this tool on Active Directory environments you own or have permission to test.
