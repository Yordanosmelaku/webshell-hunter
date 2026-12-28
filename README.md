# Web Shell Hunter

Scores PHP, JSP and ASP.NET files by how much they look like a web shell.

Python 3 only, no extra packages.

## What it finds

- Request input that is run as code or as a system command
- Hidden code that is decoded and then run
- Scripts inside upload and media folders
- Hidden and recently changed files

## Usage

```bash
python3 webshell_hunter.py /var/www/html --min-score 30
```

Run the tests with `python3 -m unittest`.

## Good to know

- Files are read as text and never executed.
- A high score needs a human review. Some admin plugins really do run commands.
- Heavily obfuscated shells can be missed. Compare with a clean copy of the site when you can.

MITRE ATT&CK: T1505.003
