"""Drives the real interposer through the shimprobe helper binary."""
import subprocess

import pytest

from stubloop.plan import FILL_ZERO, ByteTemplate, Plan
from stubloop.runner import BIN_DIR, Sandbox, read_coverage
from stubloop.trace import read_trace

PROBE_IOCTL = 2 << 30 | 8 << 16 | ord("P") << 8 | 1


def run_probe(tmp_path, plan, *args, extra_env=None):
    sandbox = Sandbox(tmp_path / "box", plan)
    env = sandbox.env(traced=True) | (extra_env(sandbox) if extra_env else {})
    proc = subprocess.run([str(BIN_DIR / "shimprobe"), *args], env=env, capture_output=True,
                          text=True, timeout=20)
    return proc, read_trace(sandbox.trace_path), sandbox


def kinds(events):
    return [e.kind for e in events]


def test_missing_device_fails_and_is_traced(tmp_path):
    proc, events, _ = run_probe(tmp_path, Plan(), "open", "/dev/watchdog")
    assert "fd_ok=0" in proc.stdout
    assert ("fs_miss", ("open", "/dev/watchdog", "0")) in [(e.kind, e.fields) for e in events]


def test_stubbed_device_resolves_inside_sandbox(tmp_path):
    proc, events, _ = run_probe(tmp_path, Plan(devices={"/dev/watchdog"}), "open", "/dev/watchdog")
    assert "fd_ok=1" in proc.stdout
    assert "fs_hit" in kinds(events)


def test_virtual_prefix_never_reaches_host_files(tmp_path):
    # /proc is virtual: a host file of that name must never be opened, even on Linux.
    proc, events, _ = run_probe(tmp_path, Plan(), "open", "/proc/cpuinfo")
    assert "fd_ok=0" in proc.stdout and "fs_miss" in kinds(events)


def test_host_dev_null_passes_through_untraced(tmp_path):
    proc, events, _ = run_probe(tmp_path, Plan(), "open", "/dev/null")
    assert "fd_ok=1" in proc.stdout
    assert not any(e.kind.startswith("fs_") for e in events)


def test_unknown_ioctl_on_stub_device_reports_miss(tmp_path):
    proc, events, _ = run_probe(tmp_path, Plan(devices={"/dev/probe"}), "ioctl")
    assert "rc=-1" in proc.stdout
    assert any(e.kind == "ioctl_miss" and e.fields[0].endswith(f"{PROBE_IOCTL:x}") for e in events)


def test_ioctl_template_serves_programmed_bytes_over_fill(tmp_path):
    template = ByteTemplate(size=8, fill=FILL_ZERO)
    template.set_bytes(0, bytes.fromhex("44332211"))
    plan = Plan(devices={"/dev/probe"}, ioctls={("/dev/probe", PROBE_IOCTL): template})
    proc, _, _ = run_probe(tmp_path, plan, "ioctl")
    assert "rc=0 out=11223344,00000000" in proc.stdout
    assert "magic=match" in proc.stdout


def test_sentinel_comparison_is_logged_after_serve_event(tmp_path):
    plan = Plan(devices={"/dev/probe"}, ioctls={("/dev/probe", PROBE_IOCTL): ByteTemplate(size=8)})
    _, events, _ = run_probe(tmp_path, plan, "ioctl")
    names = kinds(events)
    assert names.index("serve") < names.index("cmp")
    cmp_event = next(e for e in events if e.kind == "cmp")
    assert cmp_event.fields == ("4", "c", "11223344", "83828180")


def test_device_read_uses_sentinel_pattern_by_default(tmp_path):
    proc, _, _ = run_probe(tmp_path, Plan(devices={"/dev/probe"}), "read")
    assert "n=4 bytes=80818283" in proc.stdout


def test_nvram_plan_value_and_miss(tmp_path):
    proc, events, _ = run_probe(tmp_path, Plan(nvram={"k": "a b"}), "nvram", "k")
    assert "value=a b" in proc.stdout and "nvram_hit" in kinds(events)
    proc, events, _ = run_probe(tmp_path, Plan(), "nvram", "absent")
    assert "value=(null)" in proc.stdout and "nvram_miss" in kinds(events)


def test_string_sentinel_comparison_reveals_expected_value(tmp_path):
    _, events, _ = run_probe(tmp_path, Plan(nvram={"k": "SL?n:k"}), "nvram", "k")
    assert ("SL?n:k", "expected-value") in [e.fields for e in events if e.kind == "scmp"]


def test_bind_is_forced_to_ephemeral_port_and_input_is_delivered(tmp_path):
    def env(sandbox):
        sandbox.input_path.write_bytes(b"hello")
        return {"STUBLOOP_INPUT": str(sandbox.input_path)}
    proc, events, _ = run_probe(tmp_path, Plan(), "socket", extra_env=env)
    assert "received=5:hello" in proc.stdout
    assert "unreachable" not in proc.stdout  # the second accept ends the process
    listen = next(e for e in events if e.kind == "listen")
    assert int(listen.fields[0], 16) == 80 and int(listen.fields[1], 16) != 80


def test_coverage_map_records_edges(tmp_path):
    _, _, sandbox = run_probe(tmp_path, Plan(), "open", "/dev/null")
    edges, total, bug_site = read_coverage(sandbox.cov_path)
    assert 0 < edges <= total and bug_site == 0


@pytest.mark.parametrize("path", ["/sys/class/gpio", "/etc/fw/anything", "/var/fw/state"])
def test_all_virtual_prefixes_are_denied_without_a_stub(tmp_path, path):
    proc, _, _ = run_probe(tmp_path, Plan(), "open", path)
    assert "fd_ok=0" in proc.stdout


def test_sentinel_line_given_to_sscanf_reveals_the_format(tmp_path):
    plan = Plan(files={"/etc/fw/probe.tab": "SL?f:/etc/fw/probe.tab\n"})
    proc, events, _ = run_probe(tmp_path, plan, "table")
    assert "fields=0" in proc.stdout
    assert ("SL?f:/etc/fw/probe.tab\n", 'part%%0: %x "%15[^"]"') in [e.fields for e in events if e.kind == "scanf"]


def test_string_field_of_a_parsed_line_is_compared_through_the_shim(tmp_path):
    plan = Plan(files={"/etc/fw/probe.tab": 'part%0: 1 "SL?vabcd"\n'})
    proc, events, _ = run_probe(tmp_path, plan, "table")
    assert "fields=2" in proc.stdout
    assert ("SL?vabcd", "boot") in [e.fields for e in events if e.kind == "scmp"]



def test_prefix_list_replaces_the_default_virtual_prefixes(tmp_path):
    # A firmware root filesystem keeps /var per run and leaves /proc to the host. Not
    # /tmp here: the sandbox's own files live there on Linux.
    prefixes = {"STUBLOOP_PREFIXES": "/var/:/run/"}
    proc, events, _ = run_probe(tmp_path, Plan(dirs={"/var/run"}), "open", "/var/run",
                                extra_env=lambda _: prefixes)
    assert "fd_ok=1" in proc.stdout
    assert ("fs_hit", ("open", "/var/run", "0")) in [(e.kind, e.fields) for e in events]
    _, events, _ = run_probe(tmp_path, Plan(), "open", "/proc/cpuinfo", extra_env=lambda _: prefixes)
    assert not any(e.kind.startswith("fs_") for e in events)
