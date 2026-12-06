"""Combine built-in and workspace catalogs and index software by operating system."""

def overlay(recipes, builtins):
    selected = {r["id"]: i for i, r in enumerate(recipes[:builtins])}
    seen = {}
    for i in range(builtins, len(recipes)):
        r = recipes[i]
        id = r["id"]
        if not id or id in ["switch", "router"] or id in seen or not r["module"] or not r["function"]:
            fail("invalid extension recipe %r" % id)
        seen[id] = True
        selected[id] = i
    return selected.values()

def software_library(recipes, aliases, references):
    titles, systems = {}, {}
    def add(id, title, target):
        titles.setdefault(id, title)
        systems.setdefault(id, {}).setdefault(target["os"], target)

    for recipe in recipes or []:
        for field in recipe.get("fields") or []:
            if field["key"] != "software":
                continue
            for option in field.get("options") or []:
                id = option["value"]
                if type(id) != "string" or not id:
                    continue
                target = dict(os = recipe["title"], availability = "lab", recipe = recipe["id"], package = id)
                add(id, option["label"], target)
                for alias in aliases or []:
                    if alias["package"] == id:
                        add(alias["id"], alias["title"], dict(target, via = option["label"]))
    for entry in references or []:
        for target in entry.get("targets") or []:
            add(entry["id"], entry["title"], target)
    return [dict(id = id, title = titles[id], targets = [systems[id][os] for os in sorted(systems[id])])
            for id in sorted(titles, key = lambda id: (titles[id], id))]
