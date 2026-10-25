"""Runs the selected controls. A failure to test one control is recorded as an ERROR for
that control and never stops the rest of the run: an auditor needs to know which controls
could not be tested, not to lose the whole evidence set because of one permission gap."""

from __future__ import annotations

import logging

from botocore.exceptions import BotoCoreError, ClientError

from .context import AwsContext
from .models import CheckResult, Control, Outcome, Status
from .registry import CheckFn

log = logging.getLogger(__name__)


def run_controls(ctx: AwsContext, controls: list[tuple[Control, CheckFn]]) -> list[CheckResult]:
    results = []
    for control, fn in controls:
        log.info("Testing %s %s", control.control_id, control.title)
        try:
            outcome = fn(ctx)
            results.append(CheckResult(control, outcome))
        except ClientError as err:
            code = err.response.get("Error", {}).get("Code", "ClientError")
            message = err.response.get("Error", {}).get("Message", str(err))
            results.append(_error(control, f"{code}: {message}"))
        except (BotoCoreError, TimeoutError, OSError) as err:
            results.append(_error(control, f"{type(err).__name__}: {err}"))
        except Exception as err:  # noqa: BLE001 - recorded, never swallowed silently
            log.exception("Unexpected error testing %s", control.control_id)
            results.append(_error(control, f"{type(err).__name__}: {err}"))
    return results


def _error(control: Control, message: str) -> CheckResult:
    outcome = Outcome(
        Status.ERROR,
        "The control could not be tested. See error for the reason.",
        0,
        [],
        {"error": message},
    )
    return CheckResult(control, outcome, error=message)
