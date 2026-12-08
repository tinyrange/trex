"""Build the KolibriOS EFI system partition and its FAT12 RAM disk."""

load(":pc_efi.star", "EFI_SYSTEM", "fat_tree")

def kolibrios_disk(source):
    """Builds a GPT disk with fresh FAT32 and FAT12 volumes from a KolibriOS hybrid image."""
    original = [p["file"] for p in filesystem.gpt(source).partitions if p["type_guid"] == EFI_SYSTEM]
    if len(original) != 1:
        fail("expected the KolibriOS hybrid image with one EFI system partition")
    volume = filesystem.fat(original[0])
    root = directory()
    for path in ["/EFI/BOOT/BOOTX64.EFI", "/EFI/KOLIBRIOS/KOLIBRI.KRN"]:
        root.write(path, volume[path])
    ramdisk = "/EFI/KOLIBRIOS/KOLIBRI.IMG"
    root.write(ramdisk, filesystem.fat12(fat_tree(filesystem.fat(volume[ramdisk])),
        size = 1440 * 1024, label = "KOLIBRIOS", directory_label = False))
    config = "/EFI/KOLIBRIOS/KOLIBRI.INI"
    # Use the firmware's current GOP mode. The release requests a resolution
    # that CrumbleCracker's single-mode GOP does not advertise.
    lines = [line for line in volume[config].read().splitlines() if not line.strip().lower().startswith("resolution=")]
    root.write(config, "\r\n".join(lines) + "\r\n")
    esp = filesystem.fat32(root, size = 64 << 20, hidden_sectors = 2048, label = "KOLIBRIOS")
    return filesystem.gpt(esp.size + (2 << 20), disk_guid = "122da9cf-a41c-4d95-8c06-22c9618d3776").partition(
        esp, name = "KolibriOS", start_lba = 2048, type_guid = EFI_SYSTEM,
        partition_guid = "6189dcfe-ef36-4f52-b808-df1ccc7a6b54")
