# IMAP Email Backup Tool

Utility for backing up mail from an IMAP server.

- Downloading all mailbox folders
- Saving emails in HTML and TXT (raw) formats
- Extracting and saving attachments

```bash
make build
./imap_backup.elf \
  --host="server.com" \
  --login="my@server.com" \
  --password="123"
```
