"""Installs a network adapter and TCP/IP the way ReactOS's GUI setup would.

The image construction skips the second setup stage, where netcfgx installs
TCP/IP and the PnP manager installs the adapter. Everything here is derived
from the media's own INFs; the caller supplies only the hardware facts of
the adapter the target machine presents.
"""

NET_CLASS_GUID = "{4D36E972-E325-11CE-BFC1-08002BE10318}"
_CCS = "SYSTEM\\CurrentControlSet\\"

def _quote(value):
    return "\"" + value.replace("\"", "\"\"") + "\""

def _has(inf, section):
    return section in [name for name, unused_key, unused_values in inf.directives]

def _rows(inf, section):
    if not _has(inf, section):
        fail("INF has no section " + section)
    return [row for row in inf[section].values()]

def addreg_patches(inf, section, relative_root):
    """Returns SYSTEM patches for an AddReg section, resolving HKR to relative_root."""
    lines = ["[AddReg]"]
    for row in _rows(inf, section):
        root, subkey = row[0], row[1] if len(row) > 1 else ""
        if root.upper() == "HKR":
            root, subkey = "HKLM", relative_root + ("\\" + subkey if subkey else "")
        fields = [root, _quote(subkey), _quote(row[2] if len(row) > 2 else "")]
        if len(row) > 3:
            fields.append(row[3])
        fields.extend([_quote(value) for value in row[4:]])
        lines.append(",".join(fields))
    return windows.inf_patches(windows.inf("\n".join(lines) + "\n"), hive = "SYSTEM")

def _list(value):
    return value if type(value) == "list" else [value]

def _image_path(binary_path):
    return binary_path.replace("%12%", "system32\\drivers").replace("%11%", "%SystemRoot%\\system32")

def service_patches(inf, section):
    """Returns (service names, SYSTEM patches) for an INF Services section."""
    entries = inf[section]["AddService"]
    if entries and type(entries[0]) == "string":
        entries = [entries]
    names, patches = [], []
    for entry in entries:
        name, install = entry[0], inf[entry[2]]
        key = "/ControlSet001/Services/" + name
        names.append(name)
        for value_name, field, kind in [
            ("Type", "ServiceType", "REG_DWORD"), ("Start", "StartType", "REG_DWORD"),
            ("ErrorControl", "ErrorControl", "REG_DWORD"), ("ImagePath", "ServiceBinary", "REG_EXPAND_SZ"),
            ("Group", "LoadOrderGroup", "REG_SZ"), ("DisplayName", "DisplayName", "REG_SZ"),
            ("Description", "Description", "REG_SZ"), ("ObjectName", "StartName", "REG_SZ"),
        ]:
            if field not in install:
                continue
            value = install[field][0]
            if kind == "REG_DWORD":
                value = int(value, 0)
            elif field == "ServiceBinary":
                value = _image_path(value)
            patches.append({"key": key, "name": value_name, "type": kind, "value": value})
        for addreg in _list(install.get("AddReg", [])):
            patches.extend(addreg_patches(inf, addreg.strip(), _CCS + "Services\\" + name))
    return names, patches

def tcpip_service_patches(nettcpip_inf):
    """Returns the Tcpip, DHCP and DNS client services nettcpip.inf installs."""
    return service_patches(nettcpip_inf, "MS_TCPIP.PrimaryInstall.Services")[1]

def net_class_patches(net_nic_inf):
    """Returns the Net device class, as NET_NIC.inf's ClassInstall32 creates it."""
    patches = [{"key": "/ControlSet001/Control/Class/" + NET_CLASS_GUID, "name": "Class", "type": "REG_SZ", "value": "Net"}]
    for addreg in _list(net_nic_inf["ClassInstall32.NT"]["AddReg"]):
        patches.extend(addreg_patches(net_nic_inf, addreg.strip(), _CCS + "Control\\Class\\" + NET_CLASS_GUID))
    return patches

def _model(inf, ids):
    """Returns (manufacturer, description, install section, matching ID) for the first matching ID."""
    for matching in [i.lower() for i in ids]:
        for manufacturer, models in inf["Manufacturer"].items():
            for description, values in inf[_list(models)[0]].items():
                # A repeated description holds one row per model line.
                for row in (values if values and type(values[0]) == "list" else [values]):
                    if matching in [i.strip().lower() for i in row[1:]]:
                        return manufacturer, description, row[0], matching
    fail("INF has no model for " + ", ".join(ids))

def adapter_patches(inf, inf_name, adapter, instance_guid):
    """Returns SYSTEM patches that install one PnP network adapter from its INF.

    `adapter` gives the instance ID, hardware and compatible IDs and location
    that the PnP manager reports for the device on the target machine.
    """
    mfg, description, section, matching = _model(inf, adapter["hardware_ids"] + adapter.get("compatible_ids", []))
    decorated = section + ".NT" if _has(inf, section + ".NT") else section
    install = inf[decorated]
    driver = NET_CLASS_GUID.lower() + "\\0000"
    driver_key = "/ControlSet001/Control/Class/" + NET_CLASS_GUID + "/0000"
    enum_key = "/ControlSet001/Enum/" + adapter["instance"].replace("\\", "/")
    services, service_reg = service_patches(inf, decorated + ".Services")
    version = inf["Version"].get("DriverVer", [""])
    connection = "/ControlSet001/Control/Network/" + NET_CLASS_GUID + "/" + instance_guid + "/Connection"
    interface = "/ControlSet001/Services/Tcpip/Parameters/Interfaces/" + instance_guid
    patches = [
        {"key": enum_key, "name": "Class", "type": "REG_SZ", "value": "Net"},
        {"key": enum_key, "name": "ClassGUID", "type": "REG_SZ", "value": NET_CLASS_GUID.lower()},
        {"key": enum_key, "name": "CompatibleIDs", "type": "REG_MULTI_SZ", "value": adapter.get("compatible_ids", [])},
        {"key": enum_key, "name": "ConfigFlags", "type": "REG_DWORD", "value": 0},
        {"key": enum_key, "name": "DeviceDesc", "type": "REG_SZ", "value": description},
        {"key": enum_key, "name": "Driver", "type": "REG_SZ", "value": driver},
        {"key": enum_key, "name": "HardwareID", "type": "REG_MULTI_SZ", "value": adapter["hardware_ids"]},
        {"key": enum_key, "name": "LocationInformation", "type": "REG_SZ", "value": adapter["location"]},
        {"key": enum_key, "name": "Mfg", "type": "REG_SZ", "value": mfg},
        {"key": enum_key, "name": "Service", "type": "REG_SZ", "value": services[0]},
        {"key": driver_key, "name": "BusType", "type": "REG_SZ", "value": str(int(install["BusType"][0], 0))},
        {"key": driver_key, "name": "Characteristics", "type": "REG_DWORD", "value": int(install["Characteristics"][0], 0)},
        {"key": driver_key, "name": "ComponentId", "type": "REG_SZ", "value": matching},
        {"key": driver_key, "name": "DriverDate", "type": "REG_SZ", "value": _list(version)[0]},
        {"key": driver_key, "name": "DriverDesc", "type": "REG_SZ", "value": description},
        {"key": driver_key, "name": "InfPath", "type": "REG_SZ", "value": inf_name},
        {"key": driver_key, "name": "InfSection", "type": "REG_SZ", "value": section},
        {"key": driver_key, "name": "InfSectionExt", "type": "REG_SZ", "value": decorated[len(section):]},
        {"key": driver_key, "name": "MatchingDeviceId", "type": "REG_SZ", "value": matching},
        {"key": driver_key, "name": "NetCfgInstanceId", "type": "REG_SZ", "value": instance_guid},
        {"key": driver_key, "name": "ProviderName", "type": "REG_SZ", "value": "ReactOS Project"},
        # NDIS names the miniport device from Export, read as one string.
        {"key": driver_key + "/Linkage", "name": "Export", "type": "REG_SZ", "value": "\\Device\\" + instance_guid},
        {"key": driver_key + "/Linkage", "name": "RootDevice", "type": "REG_SZ", "value": instance_guid},
        {"key": driver_key + "/Linkage", "name": "UpperBind", "type": "REG_SZ", "value": "Tcpip"},
        {"key": connection, "name": "Name", "type": "REG_SZ", "value": "Network Connection"},
        {"key": connection, "name": "PnpInstanceID", "type": "REG_SZ", "value": adapter["instance"]},
        # netcfgx's static TCP/IP interface values for a new adapter; DHCP and
        # TCP/IP's linkage to this NetCfgInstanceId come from the base
        # network policy (registry.star).
        {"key": interface, "name": "DefaultGateway", "type": "REG_MULTI_SZ", "value": ["0.0.0.0"]},
        {"key": interface, "name": "IPAddress", "type": "REG_MULTI_SZ", "value": ["0.0.0.0"]},
        {"key": interface, "name": "SubnetMask", "type": "REG_MULTI_SZ", "value": ["0.0.0.0"]},
    ]
    for addreg in _list(install.get("AddReg", [])):
        patches.extend(addreg_patches(inf, addreg.strip(), _CCS + "Control\\Class\\" + NET_CLASS_GUID + "\\0000"))
    return patches + service_reg
