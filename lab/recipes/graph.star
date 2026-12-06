"""Normalize saved topologies, validate their connections and plan resource changes."""

def _nodes(d):
    return d.get("nodes") or []

def _links(d):
    return d.get("links") or []

def _index(nodes):
    return {n["id"]: n for n in nodes}

def _ends(d):
    ends = {}
    for link in _links(d):
        a, b = link["a"], link["b"]
        ends.setdefault(a["node"], b)
        ends.setdefault(b["node"], a)
    return ends

def _choices(key, value):
    if key == "software" and type(value) == "string":
        value = [value] if value else []
    if type(value) != "list" or any([type(x) != "string" for x in value]):
        return None
    values = sorted({x: True for x in value})
    if key == "packages" and (len(values) > 32 or not all([valid_apk_selection(x) for x in values])):
        return None
    return values

def _value(n, r, key):
    cfg = n.get("config") or {}
    if key in cfg:
        value = cfg[key]
        if key in ["software", "packages"]:
            choices = _choices(key, value)
            if choices != None:
                return choices
        return value
    for f in r.get("fields") or []:
        if f["key"] == key:
            return f.get("default")
    return None

def _string(n, r, key):
    value = _value(n, r, key)
    return value if type(value) == "string" else ""

def _votes(d, catalog, ends):
    votes = {}
    for n in _nodes(d):
        r = catalog.get(n["recipe"], {})
        if r.get("function") == "vms":
            segment = ends.get(n["id"], {}).get("node", "")
            count = _value(n, r, "votes")
            votes[segment] = votes.get(segment, 0) + (int(count) if type(count) in ["int", "float"] else 0)
    return votes

def normalize(d, catalog):
    ends = _ends(d)
    votes = _votes(d, catalog, ends)
    expected, switches = {}, {}
    legacy = {r["legacyController"]: k for k, r in catalog.items() if r.get("legacyController")}
    d["nodes"], d["links"] = _nodes(d), _links(d)
    for n in d["nodes"]:
        id, recipe = n["id"], n["recipe"]
        r = catalog.get(recipe, {})
        cfg = n.get("config") or {}
        n["config"], n["media"] = cfg, n.get("media") or {}
        if r.get("function") == "vms":
            expected[id] = votes[ends.get(id, {}).get("node", "")]
        ports = n.get("expose") or []
        if len(ports) > 16 or any([p < 1 or p > 65535 for p in ports]):
            n.pop("expose", None)
        if r.get("function") == "web_server":
            cfg.pop("memoryMiB", None)
        for key in ["software", "packages"]:
            choices = _choices(key, cfg.get(key))
            if choices:
                cfg[key] = choices
            elif choices == []:
                cfg.pop(key, None)
        if recipe == "switch":
            switches[id] = {}
        elif recipe not in catalog and recipe in legacy:
            n["recipe"] = legacy[recipe]
            cfg["role"] = "domain-controller"
    for link in d["links"]:
        for end in [link["a"], link["b"]]:
            if end["node"] in switches and end["port"] != "lan":
                switches[end["node"]][end["port"]] = True
    for link in d["links"]:
        for end in [link["a"], link["b"]]:
            used = switches.get(end["node"])
            if used != None and end["port"] == "lan":
                for i in range(1, 64):
                    port = "port%d" % i
                    if port not in used:
                        end["port"] = port
                        used[port] = True
                        break
    return dict(definition = d, votes = expected)

def _valid(f, val):
    kind = f["kind"]
    if kind == "boolean":
        return type(val) == "bool"
    if kind == "number":
        return type(val) in ["int", "float"] and val == int(val) and f.get("min", 0) <= val and val <= f.get("max", 0)
    if kind == "select":
        return val in [o["value"] for o in f.get("options", [])]
    if kind == "packages":
        choices = _choices("software", val)
        options = [o["value"] for o in f.get("options", [])]
        return choices != None and len(choices) <= len(options) and all([v in options for v in choices])
    if kind == "alpine-packages":
        return _choices("packages", val) != None
    if type(val) != "string":
        return False
    if kind == "string":
        return len(val) <= 128
    if kind == "password":
        return 0 < len(val) and len(val) <= 8192 and len(val) % 2 == 0 and all([c in "abcdefABCDEF0123456789" for c in val.elems()])
    return kind == "multiline" and len(val) <= f.get("max", 0)

def _active(slot, n, r):
    key = slot.get("when", "")
    if key == "software":
        return slot.get("equals") in (_choices(key, _value(n, r, key)) or [])
    return not key or _string(n, r, key) in slot.get("equals", "").split("|")

def _ref(slot, n):
    return (n.get("media") or {}).get(slot["key"]) or slot.get("default", "")

def _controller(n, r):
    return r.get("providesDomain") and _string(n, r, "role") == "domain-controller"

def validate(d, catalog, check_media, check_router):
    issues = []
    def add(id, field, message):
        issues.append(dict(node = id, field = field, message = message))
    if d["version"] != 1:
        add("", "version", "Use a version 1 lab definition.")
    if not d["name"].strip() or len(d["name"]) > 100:
        add("", "name", "Enter a lab name of up to 100 characters.")
    if len(_nodes(d)) > 64 or len(_links(d)) > 128:
        add("", "", "A lab can contain up to 64 nodes and 128 links.")
    ends, nodes, names, ids = _ends(d), {}, {}, {}
    votes = _votes(d, catalog, ends)
    for n in _nodes(d):
        id = n["id"]
        if id in nodes or not matches("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$", id):
            add(id, "", "Each node needs a unique ID containing letters, digits, underscores, or hyphens.")
        nodes[id] = n
        if not n["name"].strip() or len(n["name"]) > 80:
            add(id, "name", "Enter a node name of up to 80 characters.")
        if max(n["x"], -n["x"], n["y"], -n["y"]) > 100000:
            add(id, "", "The node is outside the supported canvas.")
        if n["recipe"] not in catalog:
            add(id, "recipe", "Unknown node recipe " + n["recipe"] + ".")
            continue
        r = catalog[n["recipe"]]
        if check_media != None and r.get("blocked"):
            add(id, "recipe", r["blocked"])
        if r.get("function") == "vms":
            member, scs = _string(n, r, "member"), _value(n, r, "scsID")
            scs = int(scs) if type(scs) in ["int", "float"] else 0
            if not matches("^[A-Z0-9]{1,6}$", member) or not matches("[A-Z]", member) or member in names:
                add(id, "member", "Choose a unique SCS name of 1–6 uppercase letters and digits including a letter.")
            if scs in ids:
                add(id, "scsID", "Each VMS member needs a unique SCS system ID.")
            segment = ends.get(id, {}).get("node", "")
            if _string(n, r, "boot") == "cluster" and not segment:
                add(id, "links", "Connect the live VMS member to its cluster switch.")
            if not (1 <= votes[segment] and votes[segment] <= 127):
                add(id, "votes", "Total VMS votes must be between 1 and 127.")
            names[member], ids[scs] = True, True
        fields = {f["key"]: f for f in (r.get("fields") or [])}
        for key, value in (n.get("config") or {}).items():
            if key not in fields or not _valid(fields[key], value):
                add(id, key, "This recipe does not accept the selected value.")
        name = _string(n, r, "computerName")
        if name and not matches("^[A-Za-z0-9][A-Za-z0-9-]{0,14}$", name):
            add(id, "computerName", "Use 1–15 letters, digits, or hyphens for the computer name.")
        address = _string(n, r, "address")
        if address:
            parsed = ipv4_prefix(address)
            if parsed == None:
                add(id, "address", "Enter a valid IPv4 address and prefix, such as 10.20.0.40/24.")
            elif r.get("function") == "web_server" and not parsed:
                add(id, "address", "Use a unicast IPv4 address for the Web Server.")
        if r.get("function") == "web_server":
            error = check_web_routes(_string(n, r, "routes"))
            if error:
                add(id, "routes", error)
        slots = {m["key"]: m for m in (r.get("media") or [])}
        for key, slot in slots.items():
            if check_media != None and _active(slot, n, r):
                ref = _ref(slot, n)
                error = check_media(n["recipe"], key, ref) if ref else "Choose " + slot["label"] + "."
                if error:
                    add(id, key, error)
        for key in n.get("media") or {}:
            if key not in slots:
                add(id, key, "Unknown media slot.")

    connections, used = {}, {}
    for link in _links(d):
        a, b = link["a"], link["b"]
        if a["node"] not in nodes or b["node"] not in nodes or a["node"] == b["node"]:
            add("", "links", "Connect ports on two different existing nodes.")
            continue
        ra, rb = catalog.get(nodes[a["node"]]["recipe"], {}), catalog.get(nodes[b["node"]]["recipe"], {})
        if any([end["port"] not in [p["id"] for p in (r.get("ports") or [])] for end, r in [(a, ra), (b, rb)]]):
            add("", "links", "A link refers to an unavailable Ethernet port.")
            continue
        if (ra.get("function") == "switch") == (rb.get("function") == "switch"):
            add("", "links", "Connect an Ethernet port to an isolated switch.")
            continue
        if ra.get("function") == "switch":
            a, b = b, a
        port = (b["node"], b["port"])
        if port in used:
            add(b["node"], "links", "Each switch port accepts one cable.")
        used[port] = True
        if connections.get(a["node"]):
            add(a["node"], "links", "This node has one Ethernet adapter.")
        connections[a["node"]] = b["node"]
    controllers, routers = {}, {}
    for n in _nodes(d):
        id = n["id"]
        r = catalog.get(n["recipe"], {})
        segment = connections.get(id, "")
        if r.get("function") == "router":
            if not segment:
                add(id, "links", "Connect the router’s LAN port to an isolated switch.")
            field, error, dhcp = check_router(n)
            if error:
                add(id, field, error)
            elif dhcp and segment:
                if segment in routers:
                    add(id, "dhcp", "Use one DHCP server per isolated switch.")
                routers[segment] = True
        if _controller(n, r):
            if not segment and check_media != None:
                add(id, "links", "Connect this controller to an isolated Ethernet switch.")
            if segment:
                if segment in controllers:
                    add(id, "links", "Use one domain controller per isolated switch.")
                controllers[segment] = id
        peer = _string(n, r, "domain")
        if peer:
            controller = nodes.get(peer, {})
            peer_recipe = controller.get("recipe")
            if r.get("fixedComputerName") and _string(n, r, "computerName"):
                add(id, "computerName", "Leave the computer name empty to use the controller’s preprovisioned account.")
            if not controller or peer == id or peer_recipe != r.get("domainController") or not _controller(controller, catalog.get(peer_recipe, {})):
                add(id, "domain", "Select a compatible domain controller from this lab.")
            elif not segment or segment != connections.get(peer):
                add(id, "links", "Connect the domain controller and its member to the same isolated switch.")
    return issues

def changes(draft, actual, recipes, applied_votes):
    changes = []
    def change(id, action, detail):
        changes.append(dict(node = id, action = action, detail = detail))
    desired, active = _index(_nodes(draft)), _index(_nodes(actual))
    ends, old_ends = _ends(draft), _ends(actual)
    votes, old_votes = _votes(draft, recipes, ends), _votes(actual, recipes, old_ends)
    for id, old in active.items():
        if id not in desired:
            change(id, "stop", "Remove " + old["name"] + " from the running lab.")
    for id, n in desired.items():
        r = recipes.get(n["recipe"], {})
        kind = r.get("function")
        if id not in active:
            change(id, "start", "Provision this workstation and attach it to the running domain." if _string(n, r, "domain") else "Start " + n["name"] + ".")
            continue
        old = active[id]
        if old["recipe"] != n["recipe"]:
            web = kind == "web_server" or recipes.get(old["recipe"], {}).get("function") == "web_server"
            change(id, "rebuild", "Change the node recipe and restart it." if web else "Change system recipe. Replace the guest’s temporary disk.")
            continue
        before, after = old_ends.get(id, {}), ends.get(id, {})
        if kind == "vms":
            previous = applied_votes.get(id) or old_votes.get(before.get("node", ""), 0)
            if previous != votes.get(after.get("node", ""), 0):
                change(id, "rebuild", "Update the member disk's expected votes.")
        if any([old[k] != n[k] for k in ["name", "x", "y"]]):
            change(id, "layout", "Update the editor layout and label.")
        for m in r.get("media") or []:
            if (_active(m, n, r) or _active(m, old, r)) and _ref(m, old) != _ref(m, n):
                change(id, "rebuild", "Reload the Web Server with the selected HTML file." if kind == "web_server" else
                       "Change " + m["label"] + ". Replace the guest’s temporary disk.")
        for f in r.get("fields") or []:
            if _value(old, r, f["key"]) != _value(n, r, f["key"]):
                change(id, f["impact"], "Change " + f["label"] + ".")
        if kind != "switch":
            if before.get("node", "") != after.get("node", ""):
                detail = {"router": "Move the router to a different switch.", "web_server": "Restart the Web Server on the selected lab network."}
                change(id, "rebuild", detail.get(kind, "Move the guest’s Ethernet adapter. Replace the guest’s temporary disk."))
            elif before.get("port", "") != after.get("port", ""):
                change(id, "layout", "Move the cable to a different port on the same isolated switch.")
    for id, n in desired.items():
        controller = _string(n, recipes.get(n["recipe"], {}), "domain")
        if controller and id in active and any([c["node"] == controller and c["action"] in ["rebuild", "start"] for c in changes]):
            change(id, "rebuild", "Re-establish machine trust after the controller is rebuilt.")
    return changes

def startup_order(nodes, catalog, stopping):
    def priority(n):
        r = catalog.get(n["recipe"], {})
        kind = r.get("function")
        return 0 if kind == "switch" else 1 if kind == "router" else 3 if _string(n, r, "domain") else 2
    return [n["id"] for n in sorted(nodes or [], key = priority, reverse = stopping)]

def reconcile(draft, active, changes, catalog, stop, ensure):
    discard = {c["node"]: True for c in changes if c["action"] in ["stop", "rebuild"]}
    stop([n["id"] for n in _nodes(active) if n["id"] in discard])
    nodes = _index(_nodes(draft))
    ends = _ends(draft)
    for id in startup_order(_nodes(draft), catalog, False):
        node = nodes[id]
        recipe = catalog[node["recipe"]]
        kind = recipe["function"]
        backend = kind if kind in ["switch", "router", "web_server"] else "machine"
        message = {
            "switch": "Isolated Ethernet switch available",
            "machine": "Preparing original media",
            "web_server": "Preparing HTTP service",
        }.get(backend, "")
        ensure(id, backend, ends.get(id, {}).get("node", ""), _string(node, recipe, "domain"), message)

def save_allowed(version, nodes, links):
    return version == 1 and nodes <= 64 and links <= 128

def finish_state(count, error):
    return "failed" if error else "running" if count else "idle"

def stop_needed(state, busy, count):
    return state != "stopping" and (busy or count > 0)

def begin_operation(busy, save, plan, persist, schedule):
    if busy:
        fail("wait for the current lab operation to finish")
    issues = plan()
    if issues:
        issue = issues[0]
        fail(issue.get("node", "") + " " + issue["message"])
    if save:
        persist()
    schedule("applying")

