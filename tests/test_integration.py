"""End-to-end checks on the corpus: rehosting, planted bugs and the fuzz harness."""
import pytest

from stubloop.corpus import SERVICES
from stubloop.fuzz import Executor, run_campaign
from stubloop.health import score
from stubloop.loop import rehost
from stubloop.manual import MANUAL_PLANS
from stubloop.plan import Plan
from stubloop.runner import observe


def plan_reaching(name, bug):
    plan = MANUAL_PLANS[name]()
    if bug == 502:  # the realistic manual image declares only the 8 registers that exist
        plan.reads["/dev/i2c-0"].set_bytes(3, b"\x40")
    return plan


@pytest.mark.parametrize("name,bug", [(n, b) for n, s in SERVICES.items() for b in s.bugs])
def test_reproducer_triggers_exactly_its_planted_bug(tmp_path, name, bug):
    executor = Executor(SERVICES[name], plan_reaching(name, bug), tmp_path / "exec")
    result = executor.run(SERVICES[name].reproducers[bug])
    executor.close()
    assert result.crashed and result.bug_site == bug


def test_double_delete_is_attributed_to_the_dangling_pointer_bug(tmp_path):
    executor = Executor(SERVICES["nvramd"], MANUAL_PLANS["nvramd"](), tmp_path / "exec")
    result = executor.run(b"SET a b\nDEL a\nDEL a\n")
    executor.close()
    assert result.crashed and result.bug_site == 202


def test_exit_before_input_point_is_not_reported_as_timeout(tmp_path):
    executor = Executor(SERVICES["nvramd"], Plan(), tmp_path / "exec")
    results = [executor.run(b"PING\n") for _ in range(10)]
    executor.close()
    assert not any(r.timed_out or r.crashed for r in results)


@pytest.mark.parametrize("name", SERVICES)
def test_seeds_are_benign_under_manual_stubs(tmp_path, name):
    executor = Executor(SERVICES[name], MANUAL_PLANS[name](), tmp_path / "exec")
    results = [executor.run(seed) for seed in SERVICES[name].seeds]
    executor.close()
    assert not any(r.crashed or r.timed_out for r in results)


@pytest.mark.parametrize("name", SERVICES)
def test_reproducers_cannot_fire_without_rehosting(tmp_path, name):
    executor = Executor(SERVICES[name], Plan(), tmp_path / "exec")
    results = [executor.run(data) for data in SERVICES[name].reproducers.values()]
    executor.close()
    assert not any(r.crashed for r in results)


@pytest.mark.parametrize("name", SERVICES)
def test_unrehosted_service_is_unhealthy_and_manual_stubs_serve(tmp_path, name):
    bare = score(observe(SERVICES[name], Plan(), tmp_path / "bare").observation)
    manual = observe(SERVICES[name], MANUAL_PLANS[name](), tmp_path / "manual").observation
    assert bare.started == 0 and bare.handled == 0
    assert manual.survived and manual.serving and manual.request_ok


@pytest.mark.parametrize("name", SERVICES)
def test_closed_loop_brings_service_to_serving_state(tmp_path, name):
    result = rehost(SERVICES[name], tmp_path / "loop")
    history = [i.to_json() for i in result.iterations]
    assert result.best.started > 0 and result.best.serving > 0 and result.best.handled > 0, history
    assert result.iterations[0].health.score < result.best.score


def test_fuzzer_finds_a_planted_bug_and_is_reproducible_in_shape(tmp_path):
    service = SERVICES["sensord"]
    result = run_campaign(service, MANUAL_PLANS["sensord"](), "manual", tmp_path / "c", 250, seed=3)
    assert result.execs == 250
    assert result.first_found, "expected at least one planted bug in 250 executions"
    assert result.unattributed_crashes == 0
    assert result.edges <= result.total_edges


def test_fuzzing_unrehosted_service_finds_nothing(tmp_path):
    result = run_campaign(SERVICES["nvramd"], Plan(), "unrehosted", tmp_path / "c", 40, seed=1)
    assert result.execs == 40 and not result.first_found and result.crashes == 0


def test_loop_learns_capacity_and_partition_table_from_the_program(tmp_path):
    nvramd = rehost(SERVICES["nvramd"], tmp_path / "nvramd")
    info = nvramd.plan.ioctls[("/dev/nvram", 0x80104E01)]
    assert info.field_value(8) == 16  # the largest slot count probe_device accepts
    upgraded = rehost(SERVICES["upgraded"], tmp_path / "upgraded")
    assert 'mtd0: 1 1 "firmware"' in upgraded.plan.files["/proc/mtd"]
