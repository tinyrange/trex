"""Common machine, field and media declarations."""

LAN = [dict(id = "lan", label = "NIC 1", kind = "ethernet")]

def disk(key, label, hint, **attributes):
    """Declares an input file for a machine recipe and gives the operator a media selection hint."""
    return dict(key = key, kind = "file", label = label, hint = hint, **attributes)

def field(key, label, group, kind, **attributes):
    """Declares a grouped configuration field whose changes require rebuilding the guest."""
    return dict(key = key, label = label, group = group, kind = kind, impact = "rebuild", **attributes)

def memory(initial, low, high):
    """Declares the guest RAM field with its default and allowed range in MiB."""
    return field("memoryMiB", "Memory (MiB)", "General", "number",
                 default = initial, min = low, max = high, help = "Changing RAM replaces this guest and its temporary disk.")

def option(value, label):
    """Pairs a stored choice value with its display label."""
    return dict(value = value, label = label)

def machine(id, title, year, family, group, description, module, function, backend, fields = [], media = [], ports = [], **attributes):
    """Declares a catalog machine with its guest entry point, backend, configuration fields, media and ports."""
    return dict(id = id, title = title, releaseYear = year, family = family, group = group,
                description = description, module = module, function = function, backend = backend,
                fields = fields, media = media, ports = ports, **attributes)
