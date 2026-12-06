"""HTTP application for the Virtual Lab Editor and its guest surfaces."""

def _json(value, status = 200, headers = {}):
    return web.response(json.encode(value) + "\n", status = status, headers = dict(headers, **{"Content-Type": "application/json"}))

def _error(message, status):
    return web.response(message + "\n", status = status, headers = {"Content-Type": "text/plain; charset=utf-8"})

def routes(host, streams):
    def catalog(req):
        body = dict(recipes = host.recipes, templates = host.templates)
        site = host.remote_site if req.host == host.remote_host else host.local_site
        if site != None:
            body["guestSite"] = site
        return _json(body)

    def software(req):
        return _json({"software": host.software})

    def packages(req):
        q = req.query.get("q", "")
        if len(q) > 128:
            return _error("Use a package query of up to 128 bytes.", 400)
        if host.alpine == None:
            return _error("The Alpine repository is unavailable.", 503)
        ok, result = host.alpine(q)
        return _json({"packages": result}) if ok else _error(result, 502)

    def view(req):
        body = json.encode(host.view())
        tag = '"' + sha256(body)[:24] + '"'
        if req.headers.get("if-none-match") == tag:
            return web.response("", status = 304, headers = {"ETag": tag})
        return web.response(body + "\n", headers = {"Content-Type": "application/json", "ETag": tag})

    def definition(operation):
        def handle(req):
            if len(req.body) > 512 * 1024:
                return _error("Invalid lab request.", 400)
            ok, definition = host.decode_definition(req.body)
            if not ok:
                return _error(definition, 400)
            ok, result = operation(definition)
            return _json(result) if ok else _error(result, 422)
        return handle

    def stop(req):
        return _json(host.stop())

    def media(req):
        directory = req.query.get("dir", "")
        ok, page = host.browse("" if directory == "." else directory)
        return _json(page) if ok else _error(page, 422)

    def tools(req):
        return _json({"tools": host.forms})

    def expose(req):
        if len(req.body) > 512 * 1024:
            return _error("Invalid lab request.", 400)
        ok, ports = host.decode_ports(req.body)
        if not ok:
            return _error("Invalid lab request.", 400)
        ok, result = host.expose(req.param("id"), ports)
        return _json(result) if ok else _error(result, 422)

    editor = {
        "GET /": streams.assets,
        "GET /api/catalog": catalog,
        "GET /api/software": software,
        "GET /api/alpine/packages": packages,
        "GET /api/lab": view,
        "PUT /api/lab": definition(host.save),
        "POST /api/plan": definition(host.plan),
        "POST /api/apply": definition(host.apply),
        "POST /api/run": definition(host.run),
        "POST /api/stop": stop,
        "GET /api/media": media,
        "GET /api/tools": tools,
        "POST /api/tools/{id}/token": streams.form_token,
        "POST /api/tools/{id}/run": streams.form_upload,
        "PUT /api/nodes/{id}/expose": expose,
    }
    base = "/api/nodes/{id}/surfaces/{surface}/"
    for method, path, target in [
        ("GET", "frame", streams.frame), ("GET", "display", streams.display),
        ("GET", "terminal", streams.terminal), ("GET", "serial", streams.serial),
        ("POST", "input", streams.input), ("GET", "station/screen", streams.screen),
        ("POST", "station/input", streams.keys), ("GET", "browse-session", streams.session),
        ("GET", "browse/{$}", streams.open_guest),
    ]:
        editor[method + " " + base + path] = target
    return [editor, {base + "browse/{key}/{path...}": streams.guest}]
