import random

import pytest

from stubloop.corpus import SERVICES
from stubloop.fuzz import MAX_INPUT, mutate
from stubloop.health import Observation, score
from stubloop.manual import MANUAL_PLANS
from stubloop.plan import FILL_ZERO, ByteTemplate, Plan
from stubloop.report import BEGIN_MARK, END_MARK, update_readme
from stubloop.runner import hardware_counts
from stubloop.synth import (FIELD_SENTINEL, FILE_SENTINEL, NVRAM_SENTINEL, BoundarySearch, alternatives,
                            boundary_searches, field_token, line_from_format, reactive_changes,
                            value_candidates)
from stubloop.trace import Event, decode_near_sentinel, decode_sentinel, ioctl_output_size, parse_line


def obs(**overrides):
    base = dict(survived=True, serving=True, request_ok=True, hw_attempted=4, hw_failed=0,
                edges=50, total_edges=100)
    return Observation(**{**base, **overrides})


def test_health_full_marks_components():
    health = score(obs())
    assert health.score == pytest.approx(20 + 20 + 20 + 10 + 15)


def test_health_dead_service_keeps_only_coverage_and_hw_share():
    health = score(obs(survived=False, serving=False, request_ok=False, hw_failed=3, edges=10))
    assert health.score == pytest.approx(10 * 0.25 + 30 * 0.1)


def test_health_gives_no_hw_credit_without_hardware_activity():
    assert score(obs(hw_attempted=0, hw_failed=0)).hw_clean == 0.0


def test_health_handles_missing_coverage_map():
    assert score(obs(edges=0, total_edges=0)).coverage == 0.0


def test_hardware_counts_uses_final_outcome_per_operation():
    events = [Event("fs_miss", ("open", "/dev/a", "0")), Event("fs_hit", ("open", "/dev/a", "0")),
              Event("nvram_miss", ("k",)), Event("ioctl_hit", ("ioctl:/dev/a:1",))]
    assert hardware_counts(events) == (3, 1)


def test_parse_line_unescapes_fields():
    event = parse_line("scmp\tSL?n:key\tFW%20X\n")
    assert event == Event("scmp", ("SL?n:key", "FW X"))


@pytest.mark.parametrize("value,width,expected", [
    (0x83828180, 4, (0, "little")),
    (0x80818283, 4, (0, "big")),
    (0x8584, 2, (4, "little")),
    (0x85, 1, (5, "little")),
    (0x12345678, 4, None),
    (0x83818180, 4, None),
])
def test_decode_sentinel(value, width, expected):
    assert decode_sentinel(value, width) == expected


def test_ioctl_output_size_only_for_read_direction():
    assert ioctl_output_size(2 << 30 | 12 << 16 | 0x5301) == 12
    assert ioctl_output_size(3 << 30 | 4 << 16 | 0x5706) == 4
    assert ioctl_output_size(1 << 30 | 4 << 16 | 0x5706) == 0
    assert ioctl_output_size(0x5302) == 0


def test_value_candidates_use_key_name_then_sentinel():
    assert value_candidates("http_port")[0] == "8080"
    assert value_candidates("auth_enable")[0] == "1"
    assert value_candidates("board_model")[0] == NVRAM_SENTINEL + "board_model"


def apply_all(events, plan):
    for change in reactive_changes(events):
        change.apply(plan)
    return plan


def test_misses_become_stubs():
    plan = apply_all([
        Event("fs_miss", ("open", "/dev/watchdog", "0")),
        Event("fs_miss", ("fopen", "/etc/fw/a.conf", "0")),
        Event("fs_miss", ("open", "/var/fw/x.status", "1")),
        Event("nvram_miss", ("http_port",)),
        Event("ioctl_miss", ("ioctl:/dev/watchdog:800c5301",)),
    ], Plan())
    assert plan.devices == {"/dev/watchdog"}
    assert plan.files["/etc/fw/a.conf"] == f"{FILE_SENTINEL}/etc/fw/a.conf\n"
    assert plan.dirs == {"/var/fw"}
    assert plan.nvram == {"http_port": "8080"}
    assert plan.ioctls[("/dev/watchdog", 0x800C5301)].size == 12


def test_constant_comparison_writes_expected_bytes_at_decoded_offset():
    plan = Plan(ioctls={("/dev/s", 0x1): ByteTemplate(size=8)})
    apply_all([Event("serve", ("ioctl:/dev/s:1",)), Event("cmp", ("4", "c", "53454e53", "87868584"))], plan)
    assert plan.ioctls[("/dev/s", 1)].data == {4: 0x53, 5: 0x4E, 6: 0x45, 7: 0x53}


def test_zero_constant_and_sentinel_vs_sentinel_give_no_hint():
    plan = Plan(ioctls={("/dev/s", 0x1): ByteTemplate(size=8)})
    apply_all([Event("serve", ("ioctl:/dev/s:1",)), Event("cmp", ("4", "c", "0", "87868584")),
               Event("cmp", ("4", "v", "83828180", "87868584"))], plan)
    assert plan.ioctls[("/dev/s", 1)].data == {}


def test_new_constant_invalidates_derived_checksum_bytes():
    plan = Plan(reads={"/dev/e": ByteTemplate()})
    apply_all([Event("serve", ("read:/dev/e",)), Event("cmp", ("4", "v", "deadbeef", "87868584"))], plan)
    assert plan.reads["/dev/e"].derived == {4, 5, 6, 7}
    apply_all([Event("serve", ("read:/dev/e",)), Event("cmp", ("2", "c", "4545", "8180"))], plan)
    assert plan.reads["/dev/e"].data == {0: 0x45, 1: 0x45}


def test_string_comparisons_fill_nvram_and_config_lines():
    plan = Plan(files={"/etc/fw/a": f"{FILE_SENTINEL}/etc/fw/a\n"})
    apply_all([Event("scmp", (NVRAM_SENTINEL + "board_model", "FW-X100")),
               Event("scmp", (FILE_SENTINEL + "/etc/fw/a", "max_clients="))], plan)
    assert plan.nvram["board_model"] == "FW-X100"
    assert plan.files["/etc/fw/a"] == f"max_clients=10\n{FILE_SENTINEL}/etc/fw/a\n"


def test_alternatives_cover_values_and_fills_but_never_sentinels():
    plan = Plan(nvram={"auth_enable": "1"}, ioctls={("/dev/s", 1): ByteTemplate(size=4)})
    keys = [c.key for c in alternatives(plan)]
    assert "nvram:auth_enable=0" in keys
    assert f"fill:ioctl:/dev/s:1:{FILL_ZERO}" in keys
    assert not any(NVRAM_SENTINEL in k for k in keys)


def test_plan_render_escapes_values_and_encodes_templates():
    template = ByteTemplate(size=4, fill=FILL_ZERO, data={0: 0xAB})
    text = Plan(nvram={"k": "a b"}, ioctls={("/dev/x", 0x10): template}).render()
    assert "nvram\tk\ta%20b\n" in text
    assert "ioctl\t/dev/x\t10\t0\t4\t2\t0=ab\n" in text


def test_mutate_is_deterministic_and_bounded():
    corpus = [b"A" * 3000, b"seed"]
    first = [mutate(b"B" * 3000, random.Random(7), corpus) for _ in range(20)]
    second = [mutate(b"B" * 3000, random.Random(7), corpus) for _ in range(20)]
    assert first == second
    rng = random.Random(1)
    assert all(len(mutate(b"C" * MAX_INPUT, rng, corpus)) <= MAX_INPUT for _ in range(200))


def test_every_planted_bug_has_a_reproducer_and_manual_plans_cover_corpus():
    assert set(MANUAL_PLANS) == set(SERVICES)
    for service in SERVICES.values():
        assert set(service.bugs) == set(service.reproducers)


def test_update_readme_replaces_only_marked_block(tmp_path):
    readme = tmp_path / "README.md"
    readme.write_text(f"before\n{BEGIN_MARK}\nold\n{END_MARK}\nafter\n")
    update_readme(readme, "new")
    assert readme.read_text() == f"before\n{BEGIN_MARK}\nnew\n{END_MARK}\nafter\n"


@pytest.mark.parametrize("value,width,expected", [
    (0x83828180, 4, (0, "little", 0, 4)),
    ((0x8B8A8988 - 17) & 0xFFFFFFFF, 4, (8, "little", -17, 4)),
    (0x8B8A8988 + 3, 4, (8, "little", 3, 4)),
    (0x8180 - 1, 2, (0, "little", -1, 2)),
    (0x00008180, 4, (0, "little", 0, 2)),  # a 16-bit field zero-extended for the comparison
    (0xFFFF8584, 4, (4, "little", 0, 2)),  # a signed 16-bit field sign-extended
    (0xFFFFFFFF, 4, None),
    (0x80 - 1, 1, None),
    (0x0001, 2, None),
])
def test_decode_near_sentinel(value, width, expected):
    assert decode_near_sentinel(value, width) == expected


def test_range_check_compiled_to_arithmetic_yields_the_field_value():
    # `n == 0 || n > 16` compiled as `n - 17 > -17`: the comparison sees n - 17 and 0xffffffef.
    plan = Plan(ioctls={("/dev/s", 0x1): ByteTemplate(size=16)})
    operand = (0x8B8A8988 - 17) & 0xFFFFFFFF
    apply_all([Event("serve", ("ioctl:/dev/s:1",)), Event("cmp", ("4", "c", "fffffff0", f"{operand:x}"))], plan)
    template = plan.ioctls[("/dev/s", 1)]
    assert template.data == {8: 1, 9: 0, 10: 0, 11: 0}
    assert template.fields == {8: (4, "little")} and template.field_value(8) == 1


def test_promoted_comparison_writes_only_the_field_width():
    plan = Plan(reads={"/dev/e": ByteTemplate()})
    apply_all([Event("serve", ("read:/dev/e",)), Event("cmp", ("4", "c", "4545", "8180"))], plan)
    assert plan.reads["/dev/e"].data == {0: 0x45, 1: 0x45}


def test_line_from_format_follows_literals_conversions_and_scan_sets():
    assert line_from_format('mtd0: %x %x "%31[^"]"', lambda i: f"S{i}") == 'mtd0: 1 1 "S2"'
    assert line_from_format("id%%%d\t%3c %*s%n.", lambda i: f"w{i}") == "id%1 xxx w2."
    assert line_from_format("%[abc]", lambda i: "zz") == "a"


def test_scanf_format_becomes_a_line_and_its_field_is_revealed_by_strcmp():
    path, fmt = "/proc/mtd", 'mtd0: %x %x "%31[^"]"'
    plan = Plan(files={path: f"{FILE_SENTINEL}{path}\n"})
    apply_all([Event("scanf", (f"{FILE_SENTINEL}{path}\n", fmt))], plan)
    token = field_token(path, fmt, 2)
    assert token.startswith(FIELD_SENTINEL) and len(token) == 8
    assert plan.files[path] == f'mtd0: 1 1 "{token}"\n{FILE_SENTINEL}{path}\n'
    apply_all([Event("scmp", (token[:6], "firmware"))], plan)  # a field width may truncate it
    assert plan.files[path] == f'mtd0: 1 1 "firmware"\n{FILE_SENTINEL}{path}\n'


def run_search(search, accepts):
    values = []
    while (value := search.next_value()) is not None:
        values.append(value)
        search.record(value, accepts(value))
    return values


def test_boundary_search_finds_largest_accepted_value():
    search = BoundarySearch("ioctl:/dev/s:1", 8, accepted=1)
    assert run_search(search, lambda v: v <= 16) == [2, 4, 8, 16, 32, 24, 20, 18, 17]
    assert search.accepted == 16


def test_boundary_search_stops_at_once_for_an_exact_match():
    search = BoundarySearch("read:/dev/e", 0, accepted=0x4545)
    assert run_search(search, lambda v: v == 0x4545) == [0x8A8A]
    assert search.accepted == 0x4545


def test_boundary_searches_cover_only_checked_fields_within_their_width():
    template = ByteTemplate(size=8, data={0: 1, 4: 7}, fields={0: (1, "little")})
    searches = boundary_searches(Plan(reads={"/dev/e": template}))
    assert [(s.source, s.offset, s.accepted, s.limit) for s in searches] == [("read:/dev/e", 0, 1, 255)]


def test_emulated_platform_hands_the_interposer_to_the_guest_linker(tmp_path):
    from stubloop.corpus import SERVICES
    from stubloop.runner import Platform
    emulated = Platform("arm", tmp_path, asan=False, emulator=("qemu-arm", "-L", "/sysroot"))
    binary = emulated.binary(SERVICES["nvramd"], feedback=False)
    assert emulated.command(binary, ("-x",)) == [
        "qemu-arm", "-L", "/sysroot", "-E", f"LD_PRELOAD={tmp_path}/lib/libstubshim.so", str(binary), "-x"]
    # The host must not preload a foreign-architecture library into the emulator itself.
    assert not {"LD_PRELOAD", "DYLD_INSERT_LIBRARIES"} & set(emulated.env())
    # Without a comparison build the regular run supplies the feedback.
    assert emulated.binary(SERVICES["nvramd"], feedback=True) is None
