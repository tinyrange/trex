"""Construct the Haiku anyboot release as a writable UEFI system disk."""

load(":pc_efi.star", "EFI_SYSTEM", "fat_tree")

_BFS = "42465331-3ba3-10f1-802a-4861696b7521"

def haiku_disk(source):
    """Builds an x86-64 GPT disk with fresh EFI and BFS volumes from an original Haiku anyboot image."""
    parts = filesystem.mbr(source).partitions
    efi = [p.file for p in parts if p.type == 0xef]
    system = [p.file for p in parts if p.type == 0xeb]
    if len(efi) != 1 or len(system) != 1:
        fail("expected one EFI partition and one BFS partition in the Haiku x86-64 anyboot release")
    first = 2048
    esp = filesystem.fat32(fat_tree(filesystem.fat(efi[0])), size = 64 << 20,
        hidden_sectors = first, label = "HAIKU EFI")
    root = filesystem.bfs_rebuild(system[0])
    root_lba = first + esp.size // 512
    image = filesystem.gpt((root_lba + root.size // 512 + 2048) * 512,
        disk_guid = "0305ce33-b81d-4134-821e-dfe4444bb8f1")
    image = image.partition(esp, name = "Haiku EFI", start_lba = first, type_guid = EFI_SYSTEM,
        partition_guid = "8ad8ef78-e17b-4162-893a-c9cfca6d3ef8")
    return image.partition(root, name = "Haiku", start_lba = root_lba, type_guid = _BFS,
        partition_guid = "e1af2b8b-e4d9-4476-b976-0e6609202dc1")
