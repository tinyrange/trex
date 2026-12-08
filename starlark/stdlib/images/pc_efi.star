"""Common disk construction for PC releases with a FAT EFI partition."""

EFI_SYSTEM = "{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}"

def fat_tree(volume):
    """Copy the original file entries into an editable in-memory directory."""
    root = directory()
    pending = [path for path in volume["/"].files if path != "/$metadata"]
    while pending:
        path = pending.pop()
        entry = volume[path]
        if type(entry) == "directory":
            root.mkdir(path)
            pending.extend(entry.files)
        else:
            root.write(path, entry)
    return root
