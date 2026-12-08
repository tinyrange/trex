"""Boot Bell Labs Plan 9 on CrumbleCracker and write and reopen a Fossil file in rio."""

load("//scripts/images:plan9.star", "plan9_disk", "plan9_machine")
load("@stdlib//vmm:automation.star", "paced_chord", "paced_tap", "wait_duration")

def _region(frame, x, y, width, height):
    pixels = [frame.pixel(i, j) for j in range(y, y + height) for i in range(x, x + width)]
    return hex(crypto.hash("sha256", bytes([c for p in pixels for c in [p.r, p.g, p.b]])))

def _wait_serial(vm, console, marker, timeout):
    log = ""
    deadline = clock.monotonic() + timeout
    while vm.running and clock.monotonic() < deadline:
        chunk = console.read_available(maximum = 4096)
        if chunk:
            log = (log + str(chunk))[-4096:]
            if marker in log:
                return
        wait_duration(vm, 0.75)
    fail("Plan 9 console did not report " + repr(marker), log)

def _wait_frame(vm, x, y, width, height, expected, timeout):
    deadline = clock.monotonic() + timeout
    observed = None
    while vm.running and clock.monotonic() < deadline:
        png = vm.screenshot()
        frame = image.decode(png)
        if frame.width == 800 and frame.height == 600:
            observed = _region(frame, x, y, width, height)
            if observed in expected:
                return png
        wait_duration(vm, 0.75)
    fail("Plan 9 did not render the expected rio text at (%d, %d); last region hash %s" % (x, y, observed))

def _focus_shell(vm):
    inspect = vm.extension("cc.v1")
    for _ in range(150):
        state = inspect.state()["svga"]
        # Click on the same line as the verified prompt. Acme can start with
        # the mail pane immediately beneath the shell's first line.
        dx, dy = 670 - state["cursor_x"], 144 - state["cursor_y"]
        if abs(dx) <= 8 and abs(dy) <= 2:
            vm.pointer(buttons = ["left"])
            wait_duration(vm, 0.1)
            vm.pointer(buttons = [])
            wait_duration(vm, 0.5)
            return
        vm.pointer(x = float(max(-12, min(12, dx))), y = float(max(-12, min(12, dy))), buttons = [])
        wait_duration(vm, 0.025)
    fail("Plan 9 mouse did not reach the Acme shell")

def _type(vm, command):
    keys = {" ": "spc", "\n": "ret", "/": "slash"}
    for c in command.elems():
        if c == ">":
            paced_chord(vm, ["shift", "dot"], interval = 0.03, hold = 0.05)
        else:
            paced_tap(vm, keys.get(c, c), hold = 0.045)
        if c == "\n":
            wait_duration(vm, 0.3)

def main(args):
    if len(args) != 2:
        fail("usage: scripts/smoke/plan9_cc.star DISTRIBUTION.iso-or.7z DESKTOP.png")
    vm = plan9_machine(plan9_disk(open(args[0])))
    console = vm.channel("console")
    _wait_serial(vm, console, "init: starting /bin/rc", 120)
    # Match the Acme shell's initial term% prompt, excluding its caret.
    _wait_frame(vm, 605, 139, 34, 11, [
        "796f80107e3a24d59b5046785f09a1c3869a6f905330c490cc776788975e7f2b",
        "9ee7e5dbe8a3538e11533f125e0b368284cc6b660aae0d939f6a7f9f4866d61b",
    ], 180)
    _focus_shell(vm)
    _type(vm, "echo trexplan9proof >tmp/proof\ncat tmp/proof\ncat tmp/proof >/dev/eia0\n")
    # Report the exact file contents independently of screen rendering.
    _wait_serial(vm, console, "trexplan9proof\n", 30)
    write(args[1], vm.screenshot())
    vm.close()
    print("Plan 9 started rio and saved and reopened a file on Fossil.")
