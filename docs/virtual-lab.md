# Virtual Lab Editor

Run the editor with `trex lab` or `go run ./cmd/trex lab` from the Trex
checkout. The current guest backends use x64 Linux with access to KVM.
Open [the local editor](http://127.0.0.1:7373). A new workspace starts blank.
Use `-root` to pick a directory for its saved definition and media
configuration. The installed command embeds its built-in recipes.

The editor is organized around machines and the operating systems they run.
**Machines** (`1`) lists every machine with its system, state, switch port and
address, memory, role and software, and media status. **Topology** (`2`) shows
the same machines as a network graph for cabling. Selecting a machine in
either view opens its details in a panel docked beside the view.
**Console** (`3`) shows the displays, terminals and web surfaces of running
machines in place.

Press `N` or select **+ Machine** to add a machine. The picker files each
system family under its vendor or lineage, such as Windows, IBM or Unix, and
orders a product line by version. Each row shows what sets a system apart: an
Ethernet adapter, a domain role, preinstallable software, any media files this
host does not yet bind, the default memory and the release year. Type to
search by title, family or year, press Enter to add, or Shift+Enter to add
several. PgUp and PgDn step through the families. A check seal marks a system
with recorded evidence of working inside the lab; hover it to read the
evidence, and select **Proven only** or press Alt+P to list just those systems. **Ethernet** in the picker's footer plugs the new machine into an
existing or new switch. `T` opens the templates with a preview of each
topology. `Ctrl+K` searches machines, systems, templates and commands, and `?`
lists the keyboard shortcuts.

Edits in the details panel change the draft at once and can be undone with
`Ctrl+Z`. The **Ethernet** field moves the machine between switches without
the topology view. A marker beside a field shows where the draft differs from
the running machine. **Save** retains the draft on the server. **Start lab**
or **Apply changes** checks the draft and shows which machines will start,
stop, or rebuild; applying also saves the draft. **Start**, **Stop** and
**Rebuild** on a machine act on that machine, together with the switch or
domain controller it needs, and leave the saved lab unchanged. The editor
shows the plan first when such an action would affect other machines.
**Lab → Export definition** produces a shareable JSON lab without host media
bindings. Import loads it into the draft. Choose your own media before
applying.

Open a running machine's display, terminal or browser from its row, its
details panel, or with `O`. It opens in the **Console** view: running machines
are listed on the left and the selected machine's surfaces are tabs across the
top, so a system with many terminals keeps them one keystroke apart. A
terminal or browser stays connected while another tab is showing. A display
stops streaming until you return to it.

Every plain key goes to the guest, including the function keys, Tab and
Escape. The console's own shortcuts use Ctrl+Alt: `1`–`9` select a surface,
`←` and `→` step through surfaces, `↑` and `↓` step through machines, `F`
toggles full screen and `M` returns to the machine list. A terminal keeps the
size its guest expects and scales its font to fill the view. In full screen a
terminal keeps Escape for the guest, so hold Escape or select **Exit full
screen** to leave. The display fits the guest picture to the view. Press
Escape to release a captured relative pointer. Its toolbar sends
Ctrl+Alt+Del, releases held keys, types text and saves a screenshot.

A machine comes up in four stages: prepare, boot, start OS and ready. While
it does, its row, topology node and console entry show the stage, the time
spent in it and the latest line from its serial console, and the header counts
the machines in each phase. Select **Watch** on a machine that has no display
or terminal yet to follow it in the console view, which lists each step with
the time it took. Once the machine has a display or terminal, that opens with
the progress in a strip above it. A system that reports readiness, such as a
login prompt, stays in start OS until then. A display-only system such as
MS-DOS or Windows stays in start OS until its display shows a picture that has
been still for ten seconds; a blinking cursor or a clock does not count as
movement. A long pause on a boot screen can pass for a settled desktop, so
check the display before relying on it. A failed machine keeps its last
console line and log.

An IBM i machine opens a native 5250 display station. Type into the input
fields and move between them with Tab; the keyboard locks until the host
answers. Enter sends Enter, F1–F12 send PF1–PF12 and Shift adds twelve, Page
Up is Roll Down and Page Down is Roll Up, Esc is Attn and Shift+Esc is System
Request. Ctrl+Enter or the numpad Enter is Field Exit, the numpad plus and
minus are Field+ and Field−, Insert toggles insert mode, and the right Ctrl key
resets a locked keyboard. The station follows each field's format: a numeric
field refuses other characters, a field exit right-adjusts where the host asks
for it, Field− puts the sign in a signed numeric field's last position, and a
field that requires a field exit holds the cursor until you press one. In a
numeric-only field, Field− makes the value negative and shows a minus beside
its last digit. A
refused key shows its reason in the status line. **Keys** shows every PF and command key as a button.
The line under the screen shows the keyboard state, the host status and the
cursor position.

To reach a guest from outside the lab, add its TCP ports under **Host access**
in the details panel's Network section. Each port is published on the lab host
and listed with its address, which you can copy or open. An address marked
**tailnet** is reachable from your other tailnet devices; one marked **this
host** only from the computer running the lab. A port waits until the lab
knows the guest's address, which needs a switch and either a static address
or a lease. Changes apply to a running machine at once.

The details panel shows the same stages, the current message and console
line, and a small live picture of the machine's display. Its **Runtime**
section adds the login hints, the steps so far and the latest log entries. Press `L` to open the
log panel under the view, and filter it by machine. The panel shows each
machine's last 200 entries. The lab retains 2,000 per machine; a
[Starlark session](#operate-the-lab-from-starlark) reads them all.
Select **Inspect failure** in the status bar, or a failed state in the list,
to open the affected machine's startup details, including recipe messages and
any script traceback.

The editor fetches lab state only while its tab is visible. It checks an idle
lab every ten seconds, a running one every two, and one with a machine still
coming up every second.

Each catalog entry declares its configuration fields, media, and ports. Its
Starlark recipe composes the existing image builders and starts one node. The
lab manager owns the graph and applies changes in dependency order. Existing
smokes can still exercise the shared builders and check guest behavior.

## Local media discovery

For a mounted media collection, save a `local/lab-media.json` file in the
workspace. The `local` directory is ignored by Git.

```json
{
  "directory": "/path/to/mounted/media",
  "manifest": "lab-media-manifest.json",
  "exclude": ["private", "lost+found"],
  "names": {"linux": "Linux"}
}
```

Each visible subdirectory of `directory` becomes a library in the details
panel's **Media → Browse** picker. `exclude` omits named subdirectories. `names`
sets optional library labels, which are also used in saved media references.
Files added within a library appear when it is browsed again. Restart the
editor server to discover new top-level libraries or reload the configuration.

The optional manifest maps recipe IDs to media slots. References use a library
label followed by the path inside that library. The manifest path is relative
to the configuration file. For example, a `local/lab-media-manifest.json` can
include the following entry.

```json
{
  "debian-live": {"system": "Linux/debian-live.iso"}
}
```

The same defaults apply to new nodes, existing drafts and imported templates.
The **Media** section shows the resolved references and can override each one.
**Reset** removes an override. Defaults are resolved by the local server
and do not become part of a shared lab export. If a default file is moved,
the apply plan asks you to locate it again.

Use `-media-config` for a different configuration file. Explicit `-media-root`
flags take precedence over the workspace default. You can combine them with an
explicit `-media-config` when the resulting library names are distinct.

## Built-in recipes and networking

Trex includes an isolated switch, a DHCP router, an Alpine serial shell,
Debian and Ubuntu live environments, Fedora rescue, MS-DOS 6.22, and
Windows 1.01. Supply original installation media where the recipe asks for it.

Open **Software** to search by program or operating system and add an
application to an existing or new compatible guest. Each guest can hold
multiple packages. Its **Software** section shows the selection and lets you
remove packages. The next lab apply constructs the guest with all the chosen
packages. Older definitions with one application keep that selection.
**Compatibility** includes titles covered by standalone guest tests.

Connect a guest adapter to a numbered switch port. The editor shows the ports
in use and the next available one. Numbers are saved with the definition and
older graphs with a single shared port receive distinct numbers on load.

Linux profiles include an Alpine serial shell built from the current upstream
packages, Debian and Ubuntu live media, and Fedora Server rescue media. The
original-media profiles boot the kernel and initramfs from the supplied ISO
on CC. The live system reads the same ISO through a read-only disk. These
guests can connect to the Lab's isolated switches.

The system picker shows the year for fixed OS releases and orders each group
from oldest to newest. Live-media recipes that accept different releases leave
the year open.

### FreeDOS, KolibriOS and Haiku

These guests build their disks in memory and boot on CrumbleCracker. Each
recipe fetches original media by default. To use media from your library, set
**System → Boot media** to **Use a local media file**.

| Guest | Original media | Boot surface |
| --- | --- | --- |
| FreeDOS 1.4 | LiteUSB ZIP. [FreeDOS releases](https://www.freedos.org/download/) | The rebuilt FAT16 disk boots to FreeCOM. Run `EDIT` to open FreeDOS Edit. |
| KolibriOS | English hybrid UEFI/BIOS `.raw` image. [KolibriOS builds](https://www.kolibrios.org/en/download) | The rebuilt FAT32 EFI partition and FAT12 RAM disk boot to the 1280×720 desktop. Use a relative mouse. |
| Haiku R1/beta6 | x86-64 anyboot ISO. [Haiku downloads](https://download.haiku-os.org/) | The rebuilt EFI and BFS volumes boot from NVMe. Choose **Try Haiku** to open Tracker. |

### Alpine package selection

The guest boots the BusyBox, musl and kernel packages that the Alpine 3.22
repository lists when it is built. The lab reads the signed repository index
and checks each package against it, so no version is fixed in the recipe and
a guest built next month may run a newer kernel.

In **Alpine Linux 3.22 → Software**, search the upstream x86-64 main and
community repositories and select packages to include. Apply the lab to
resolve dependencies, verify the signed repository and package identities,
and build a fresh initramfs in memory. The serial console opens in the
resulting guest. The lab definition records the versions shown in the picker.
When the mirror has replaced one of them, the guest gets the version it lists
now and the machine's log says so. Packages that require an unimplemented
install hook report the package and hook during apply.

### Web Server and embedded browser

Add a **Web Server** node and apply the lab. Open its **Browser** surface to
visit the example site. To serve a different page, choose **HTML file** under
**HTTP** and bind a self-contained HTML file in **Media**. Set its
**Ethernet** field to an isolated switch and set a static IPv4 address or add a DHCP router
to make its HTTP service available to other guests on that segment.

The Go HTTP service runs directly on the isolated lab network and starts
without a guest OS. Set **HTTP port** under **Network** and use **HTTP
routes (JSON)** in the **HTTP** section to add or override responses. Route
paths match exactly. A missing method defaults to GET, and a missing
status defaults to 200. Choose **Routes only** to serve just those routes.

```json
[
  {
    "method": "GET",
    "path": "/health",
    "status": 200,
    "headers": {"Content-Type": "application/json"},
    "body": "{\"ready\":true}"
  }
]
```

The sandboxed browser reaches the same service through a private in-memory
connection. Use the toolbar to go back, go forward, reload, or open another
path on the same server. Rebuilding or stopping the node closes its browser
session. The node's log records request methods, paths, and response statuses.

### IRIX on the SGI Indy

Add **IRIX 6.5.22 (SGI Indy)**. Bind the two Foundation archives, three
6.5.22 Overlay archives, and November 2003 Applications archive. The node
decodes the discs in parallel and builds an XFS disk in memory. The generated
image boots the distribution kernel directly and skips the automatic kernel
rebuild during startup. You can also select **Installed CHD disk** as the boot
media and bind an installed 6.5.22 Indy disk. Construction and startup can take
several minutes. Open **Display** and wait for the visual login, then choose a
guest account.

Start the Lab with `-prepare-irix` to boot the default six-disc image in the
background. Once the service prints `IRIX template — Ready`, applying a node
with the same media starts from the login screen. Each guest gets private RAM,
devices, and disk writes. The prepared template lives in memory and is rebuilt
when this service restarts with the flag enabled.
The native Indy backend does not depend on KVM. See the [Indy recipe and
guest controls](ip24.md#interactive-browser-desktop).

V1 Ethernet domains are isolated. A switch can connect multiple guests. Guest
networking is offered on profiles that have Ethernet configuration. Running
nodes show their configured IPv4 address or one observed on the isolated
switch. Guests using NetBEUI alone have no IPv4 address to show.

Add a **Router** and connect its **LAN** port to a switch to serve IPv4 DHCP
and DNS on that segment. DHCP clients automatically get the router's DNS
address and the `lab.test` search domain. Alpine uses DHCP when its static
address is blank. Static clients can use the router's LAN address for DNS.

DNS resolves running nodes on the same switch by node ID or a unique node
name. Labels use lowercase letters and numbers, with hyphens between words.
For example, a node named **Web Server** is reachable at `web-server.lab.test`.
Under **Network**, you can change the LAN address and prefix, the lease range
and duration, or specify a **DHCP DNS override**. The router serves the local
domain over UDP and TCP port 53.

Guest disk writes and Linux live sessions are temporary. A rebuild can discard
guest changes. The apply plan says when this will happen. Reusing a saved lab
rebuilds its guests from their definition and media.

## Deploy on your tailnet

The listener binds loopback. Configure a Tailscale Serve HTTPS proxy to its
port and pass the HTTPS origin and allowed Tailscale login.

```sh
trex lab -listen 127.0.0.1:7373 \
  -tailnet-origin "https://your-device.example.ts.net:9444" \
  -tailnet-user "your-tailscale-login"
tailscale serve --bg --https=9444 http://127.0.0.1:7373
```

Use a separate `-state` file for each workspace. Only configured media roots
are browsable. The login identifies the single editor owner in this preview.
Add `-run-saved` to apply the saved definition when the server starts.

Web applications that require a top-level tab can use a separate origin.
Pass `-guest-web node/web` with the desired node ID and `-guest-web-origin`
with a different Tailscale Serve HTTPS endpoint. Proxy that endpoint to
`-guest-web-listen`, which defaults to `127.0.0.1:7377`. The editor opens
that surface in a separate tab and the same tailnet login protects it.

## Extend the catalog

A Go launcher can call `labfrontend.Run` with a `labfrontend.Extension`
to register additional guest recipes, templates, software aliases and
compatibility entries. Each `lab.Recipe` declares its fields, media and
ports and names a Starlark module and function. Use an `@stdlib//` label
for embedded Trex policy or a `//` label for a module under the workspace
selected by `-root`. The module is trusted local policy. The recipe's
function receives `(kind, config, media, lan, mac, trust)` and returns a
record containing `vm` and any optional console, address or status message.
When `vm` stops cleanly, such as an ACPI power-off, the node stops and its log
records the reason. Any other stop, such as a triple fault or a device error,
fails the node with the machine's reason and detail.

For a guest HTTPS browser surface, return the guest's IPv4 `address` and an
`https` record with `lan` (a virtual switch), `peer_ip` (the browser's IPv4
address on that segment), `mac` (the guest NIC), `host` (the TLS name with
port), and `ca` (the guest's PEM root certificate bytes). The browser connects
through a virtual Ethernet peer and verifies the guest certificate.

A recipe whose record has a `console` can add `ready`, the text (or list of
texts) that the console prints once the system is usable. Without it, a
recipe with a display is watched until the picture settles. Set
`display_ready` to a number of seconds to change the quiet period, to a
dictionary such as `{"quiet": 20, "width": 800, "height": 600}` to also require
a video mode of at least that size, or to `False` to report the machine ready
as soon as it exists. The picture counts as still while at most 1/200 of its
pixels change between samples, which lets a blinking cursor through; add
`"strict": True` when a small busy spinner must keep the guest starting.
`"detail"` (a share below 1, such as `0.25`) ignores pictures in which fewer
than that share of pixels differ from the most common colour, so a dark
screen holding one small window does not count; leave it out for systems
whose usable screen is a console or a plain background.

`Extension.Verified`, or a `verified` dictionary beside `recipes` in a
scripted catalog, maps recipe IDs to evidence that the system has worked in
the lab. The picker shows it on the check seal. It can name built-in recipes
that the extension leaves as they are.

The extension can reuse a built-in guest ID to specialize its implementation.
Definitions continue to refer to the same ID. Each launcher supplies its own
set of recipe modules and original-media requirements.

## Operate the lab from Starlark

Start the lab with `-repl` to serve Starlark sessions that operate it, for
scripts and coding agents. Send Starlark with `trex lab repl` from the same
workspace.

```sh
trex lab -repl
trex lab repl -c 'lab.recipes("alpine")'
```

A session keeps its variables, and whatever they hold, between calls. Each
call sends one chunk, streams what it prints, prints the value of a final
expression and binds it to `_`. An error is reported with its traceback, the
command exits with status 1, and the session carries on. Pass a script file,
or `-` to read one from standard input; with a terminal and no script it
prompts. `-session NAME` selects another session, `-list` shows them and
`-close` ends one and releases what it holds. Interrupting the command
abandons the running chunk and keeps the session.

```python
d = lab.definition()
d["nodes"].append({"id": "box", "name": "Box", "recipe": "alpine",
                   "x": 0, "y": 0, "config": {}, "media": {}})
lab.plan(d)["issues"]       # [] when the lab can start
lab.apply(d)
lab.wait()                  # every machine running, or the reason one failed
box = lab.node("box")
box.expect("# ")            # console output up to the prompt
box.send("uname -r\n")
box.expect("# ")
```

| Call | Result |
| --- | --- |
| `lab.view()` | The state the editor polls: draft, running definition, machines. |
| `lab.definition()` | The saved draft, as a dictionary you can change. |
| `lab.recipes(query = "")`, `lab.recipe(id)` | A compact catalog listing; one recipe with its fields and media. |
| `lab.plan(d)`, `lab.save(d)`, `lab.apply(d)`, `lab.run(d)`, `lab.stop()` | The editor's Plan, Save, Apply, per-machine Start/Stop, and Stop lab. |
| `lab.wait(phase = "running", nodes = None, timeout = 600)` | Waits for the named machines, or all of them. Fails with the message and last log lines of a machine that failed or stopped. |
| `lab.node(id)` | A machine. `phase`, `message`, `activity`, `address` and `surfaces` read its current state. |
| `node.wait(phase, timeout)`, `node.view()`, `node.log(last = 0)` | Wait for one machine; its full state; its retained log. |
| `node.expect(text, surface, timeout = 60)` | Waits for a text, or one of a list, in console output the session has not read, and returns the output up to it. |
| `node.read(surface, timeout = 0)`, `node.text(surface)` | Output since the session last read; everything the console retains. |
| `node.send(text, surface)` | Types on a terminal, or on the display when the machine has no terminal or `surface` names the display. |
| `node.keys(keys)`, `node.input(event)` | A key chord such as `["ctrl", "alt", "delete"]`; one display event in the editor's form. |
| `node.screenshot(surface)` | The display as PNG bytes; `write(path, data)` saves it. |
| `node.expose(ports)` | Publishes guest TCP ports and returns where they listen. |

Console text is returned without terminal control sequences. Waiting calls
take a `timeout` in seconds and fail when it passes. Sessions load workspace
modules with `load("//path/module.star", ...)` and have the regular Starlark
libraries.

Sessions run trusted code as the user who started the lab. They are served
on a Unix socket, `local/lab-repl.sock` in the workspace, that only that user
can open. The editor's listener and the tailnet proxy do not offer them.
`-repl-socket` and `lab repl -socket` select another path. Close sessions
you have finished with: a session keeps every file and machine its variables
refer to.

## Add owner tools

The machine inspector and node menu list the forms bound to the machine’s
recipe. Pass `-forms alpine=examples/preview.star` when starting the Lab
to load a form module from the workspace. A Go launcher can supply the same
source through `Extension.Tools.Modules`.

Form declarations and handlers run as trusted Trex programs with the regular
Starlark libraries and native builtins. The form and its imported helpers share
the same bindings, including `lab.context`. Each submission gets a fresh runtime
thread and closes its native resources when it finishes. Use
`load(":format.star", ...)` for a sibling module, `load("//pkg:format.star", ...)`
for a workspace module, and `load("@stdlib//pkg:module.star", ...)` for the
embedded standard library. Go callers can supply workspace imports through
`Module.Files`.

A startup script can mark a form module optional with
`lab.form_module(recipe, name, optional = True)`. If the module fails to load,
the launcher logs the error and serves the other modules. Correcting the
module makes its forms available on the next start.

```python
def preview(values):
    return values["document"]

lab.form(
    id = "preview-text",
    title = "Open text file",
    run = preview,
    response = "text",
    output_extension = "txt",
    submit_on_select = True,
    fields = [lab.field(key = "document", kind = "file", label = "Text file")],
)
```

The handler receives a dictionary keyed by field name. File and secret fields
contain bytes. Text, multiline and choice fields contain strings. Empty optional
fields are absent. Return a string or bytes to produce the result. A text
response requires UTF-8. Use `response = "download"` for a binary result.
A form can also dispatch to a host function registered in `Extension.Tools.Operations`
by declaring `operation = "text.fold"` in place of `run`.

Submission is explicit by default. In a read-only viewer, set
`submit_on_select = True` to open a file as soon as it is chosen or dropped.
This option requires a single required file field and a text response.

The same owner check as the rest
of the editor protects it. Each submission uses a token that is valid for one
minute and for one call. The lab keeps the submitted values in memory for that
request only and stores neither the values nor the result. The browser names
the download from the tool ID and `output_extension`.
